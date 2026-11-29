//! Replica baseline comparison and Pod-to-Pod differential analysis (`rrudrok show diff`).

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::net::{normalize_ip, normalize_pod_uid, parse_pod_path};
use crate::reader::{
    is_runtime_boilerplate_object, AnalysisReader, ChainView, DriftFileView, PodView, ProcessView,
    QueryFilter, RuntimeObjectView, SecretLineageView, SessionBufferView,
};

#[derive(Debug, Clone, Default)]
pub struct DiffOptions {
    pub left: Option<String>,
    pub right: Option<String>,
    pub namespace: Option<String>,
    pub node: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffView {
    pub mode: String,
    pub pairs: Vec<PodDiffPair>,
    pub unmatched_groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodRefSummary {
    pub node_name: String,
    pub pod_uid: String,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessDiffItem {
    pub kind: String,
    pub side: String,
    pub host_pid: Option<i64>,
    pub comm: String,
    pub exe_path: Option<String>,
    pub go_module_path: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessPathUidConflict {
    pub side: String,
    pub host_pid: i64,
    pub process_key: String,
    pub assigned_pod_uid: String,
    pub exe_path_pod_uid: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftDiffItem {
    pub side: String,
    pub drift_kind: String,
    pub path: String,
    pub elf_classification: Option<String>,
    pub sha256: Option<String>,
    pub preview_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_names: Option<crate::reader::ProcessNames>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoObjectFieldDiff {
    pub type_name: String,
    pub category: Option<String>,
    pub field_path: String,
    pub left_value: Option<String>,
    pub right_value: Option<String>,
    pub side: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoroutineDiffSummary {
    pub left_count: usize,
    pub right_count: usize,
    pub left_only_funcs: Vec<String>,
    pub right_only_funcs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiffItem {
    pub side: String,
    pub kind: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialDiffItem {
    pub side: String,
    pub secret_id: String,
    pub secret_kind: String,
    pub key_or_label: String,
    pub anomaly_code: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodDiffPair {
    pub workload_stem: String,
    pub baseline: PodRefSummary,
    pub target: PodRefSummary,
    pub total_differences: usize,
    pub process_diffs: Vec<ProcessDiffItem>,
    pub process_path_uid_conflicts: Vec<ProcessPathUidConflict>,
    pub drift_diffs: Vec<DriftDiffItem>,
    pub go_object_diffs: Vec<GoObjectFieldDiff>,
    pub goroutine_diffs: GoroutineDiffSummary,
    pub network_diffs: Vec<NetworkDiffItem>,
    pub credential_diffs: Vec<CredentialDiffItem>,
}

pub fn compute_diff(reader: &AnalysisReader, opts: &DiffOptions) -> Result<DiffView> {
    if reader.caps.has_table("pod_diff_profiles") {
        let profiles =
            reader.read_pod_diff_profiles(opts.namespace.as_deref(), opts.node.as_deref())?;
        if reader.caps.has_table("pod_comparisons") {
            return select_comparisons(profiles, opts, |stem, left, right| {
                let raw:String=reader.conn.query_row("SELECT comparison_json FROM pod_comparisons WHERE baseline_node=? AND baseline_pod_uid=? AND target_node=? AND target_pod_uid=?",
                    rusqlite::params![left.pod_ref.node_name,left.pod_ref.pod_uid,right.pod_ref.node_name,right.pod_ref.pod_uid],|row| row.get(0))?;
                let mut pair: PodDiffPair = serde_json::from_str(&raw)?;
                pair.workload_stem = stem.to_owned();
                Ok(pair)
            });
        }
        return diff_from_profiles(profiles, opts);
    }
    synthesize_diff(reader, opts)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSignatureItem {
    pub kind: String,
    pub key: String,
    pub summary: String,
}

pub type GoObjectsByType = BTreeMap<String, Vec<(Option<String>, BTreeMap<String, String>)>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodDiffProfile {
    pub pod_ref: PodRefSummary,
    pub live_proc_count: i64,
    pub target_dump_count: i64,
    pub workload_stem: Option<String>,
    pub anomaly_score: usize,
    pub proc_sigs: Vec<ProcSig>,
    pub drift_items: Vec<DriftFileView>,
    pub go_objects_by_type: GoObjectsByType,
    pub goroutine_count: usize,
    pub goroutine_funcs: BTreeSet<String>,
    pub network_sigs: Vec<NetworkSignatureItem>,
    pub notable_secrets: BTreeMap<String, SecretLineageView>,
}

fn deduplicate_pods(mut pods: Vec<PodView>) -> Vec<PodView> {
    let mut by_key: HashMap<(String, String), PodView> = HashMap::new();
    for p in pods.drain(..) {
        let k = (p.node_name.clone(), p.pod_uid.clone());
        by_key
            .entry(k)
            .and_modify(|cur| {
                let cand_rank = (
                    !is_dead_state(&p.state),
                    p.target_dump_count,
                    p.live_proc_count,
                );
                let cur_rank = (
                    !is_dead_state(&cur.state),
                    cur.target_dump_count,
                    cur.live_proc_count,
                );
                if cand_rank > cur_rank {
                    *cur = p.clone();
                }
            })
            .or_insert(p);
    }
    let mut out: Vec<PodView> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        a.node_name
            .cmp(&b.node_name)
            .then_with(|| a.pod_uid.cmp(&b.pod_uid))
    });
    out
}

pub fn extract_pod_diff_profiles(reader: &AnalysisReader) -> Result<Vec<PodDiffProfile>> {
    let pods = deduplicate_pods(reader.pods(&QueryFilter {
        all: true,
        ..Default::default()
    })?);
    let known_pod_ips: BTreeSet<String> = pods
        .iter()
        .filter_map(|p| normalize_ip(p.pod_ip.as_deref()))
        .collect();
    let mut out = Vec::with_capacity(pods.len());
    for pod in pods {
        let workload_stem = pod.pod_name.as_deref().and_then(derive_workload_stem);
        let score = anomaly_score(reader, &pod)?;
        let proc_sigs = collect_proc_sigs(reader, &pod)?;
        let drift_items = reader
            .drift(&QueryFilter {
                all: true,
                pod: Some(pod.pod_uid.clone()),
                ..Default::default()
            })?
            .into_iter()
            .filter(|d| {
                !(d.drift_kind == "modified_exec_vma" && d.path.starts_with("anon_exec:0x"))
            })
            .collect();
        let go_objects_by_type = collect_go_object_map(reader, &pod)?;
        let g = reader.goroutines(&QueryFilter {
            all: true,
            pod: Some(pod.pod_uid.clone()),
            ..Default::default()
        })?;
        let goroutine_count = g.goroutines.len();
        let goroutine_funcs: BTreeSet<String> = g
            .goroutines
            .iter()
            .filter_map(|gr| gr.top_func_name.clone())
            .filter(|s| !s.is_empty())
            .collect();
        let network_sigs = pod_network_signatures(reader, &pod, &known_pod_ips)?
            .into_iter()
            .map(|((kind, key), summary)| NetworkSignatureItem { kind, key, summary })
            .collect();
        let notable_secrets = collect_pod_notable_secrets(reader, &pod)?;
        out.push(PodDiffProfile {
            pod_ref: pod_ref(&pod),
            live_proc_count: pod.live_proc_count,
            target_dump_count: pod.target_dump_count,
            workload_stem,
            anomaly_score: score,
            proc_sigs,
            drift_items,
            go_objects_by_type,
            goroutine_count,
            goroutine_funcs,
            network_sigs,
            notable_secrets,
        });
    }
    Ok(out)
}

fn resolve_profile_selector<'a>(
    profiles: &'a [PodDiffProfile],
    selector: &str,
) -> Result<&'a PodDiffProfile> {
    let sel_lower = selector.to_ascii_lowercase();
    if let Some(exact_uid) = profiles
        .iter()
        .find(|p| p.pod_ref.pod_uid.eq_ignore_ascii_case(selector))
    {
        return Ok(exact_uid);
    }
    let is_live_pod = |p: &PodDiffProfile| -> bool {
        !is_dead_state(&p.pod_ref.state) && (p.live_proc_count > 0 || p.target_dump_count > 0)
    };
    let matches: Vec<&PodDiffProfile> = profiles
        .iter()
        .filter(|p| {
            let full_name = format!(
                "{}/{}",
                p.pod_ref.pod_namespace.as_deref().unwrap_or(""),
                p.pod_ref.pod_name.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            p.pod_ref
                .pod_uid
                .to_ascii_lowercase()
                .starts_with(&sel_lower)
                || p.pod_ref
                    .pod_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase() == sel_lower)
                || full_name == sel_lower
        })
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0]);
    }
    if matches.len() > 1 {
        let live: Vec<&PodDiffProfile> =
            matches.iter().copied().filter(|p| is_live_pod(p)).collect();
        if live.len() == 1 {
            return Ok(live[0]);
        }
    }
    let substr: Vec<&PodDiffProfile> = profiles
        .iter()
        .filter(|p| {
            p.pod_ref
                .pod_name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(&sel_lower))
        })
        .collect();
    if substr.len() == 1 {
        return Ok(substr[0]);
    }
    if substr.len() > 1 {
        let live: Vec<&PodDiffProfile> =
            substr.iter().copied().filter(|p| is_live_pod(p)).collect();
        if live.len() == 1 {
            return Ok(live[0]);
        }
    }
    anyhow::bail!(
        "Pod selector '{}' did not resolve uniquely (found {} exact, {} partial matches)",
        selector,
        matches.len(),
        substr.len()
    );
}

fn diff_two_profiles(stem: &str, left: &PodDiffProfile, right: &PodDiffProfile) -> PodDiffPair {
    let process_diffs = diff_processes(&left.proc_sigs, &right.proc_sigs);
    let mut process_path_uid_conflicts = path_uid_conflicts(&left.proc_sigs, "baseline");
    process_path_uid_conflicts.extend(path_uid_conflicts(&right.proc_sigs, "target"));
    let drift_diffs = diff_drift_slices(&left.drift_items, &right.drift_items);
    let go_object_diffs = diff_go_object_maps(&left.go_objects_by_type, &right.go_objects_by_type);
    let goroutine_diffs = GoroutineDiffSummary {
        left_count: left.goroutine_count,
        right_count: right.goroutine_count,
        left_only_funcs: left
            .goroutine_funcs
            .difference(&right.goroutine_funcs)
            .cloned()
            .collect(),
        right_only_funcs: right
            .goroutine_funcs
            .difference(&left.goroutine_funcs)
            .cloned()
            .collect(),
    };
    let lsigs: BTreeMap<(String, String), String> = left
        .network_sigs
        .iter()
        .map(|s| ((s.kind.clone(), s.key.clone()), s.summary.clone()))
        .collect();
    let rsigs: BTreeMap<(String, String), String> = right
        .network_sigs
        .iter()
        .map(|s| ((s.kind.clone(), s.key.clone()), s.summary.clone()))
        .collect();
    let network_diffs = diff_network_maps(&lsigs, &rsigs);
    let credential_diffs = diff_secret_maps(&left.notable_secrets, &right.notable_secrets);
    let total_differences = process_diffs.len()
        + drift_diffs.len()
        + go_object_diffs.len()
        + goroutine_diffs.left_only_funcs.len()
        + goroutine_diffs.right_only_funcs.len()
        + network_diffs.len()
        + credential_diffs.len();

    PodDiffPair {
        workload_stem: stem.to_string(),
        baseline: left.pod_ref.clone(),
        target: right.pod_ref.clone(),
        total_differences,
        process_diffs,
        process_path_uid_conflicts,
        drift_diffs,
        go_object_diffs,
        goroutine_diffs,
        network_diffs,
        credential_diffs,
    }
}

pub(crate) fn store_comparisons(
    db: &rusqlite::Connection,
    profiles: &[PodDiffProfile],
) -> Result<()> {
    db.execute("DELETE FROM pod_comparisons", [])?;
    let mut insert = db.prepare("INSERT INTO pod_comparisons VALUES(?,?,?,?,?)")?;
    for left in profiles {
        for right in profiles {
            let pair = diff_two_profiles("", left, right);
            insert.execute(rusqlite::params![
                left.pod_ref.node_name,
                left.pod_ref.pod_uid,
                right.pod_ref.node_name,
                right.pod_ref.pod_uid,
                serde_json::to_string(&pair)?
            ])?;
        }
    }
    Ok(())
}

pub fn diff_from_profiles(profiles: Vec<PodDiffProfile>, opts: &DiffOptions) -> Result<DiffView> {
    select_comparisons(profiles, opts, |stem, left, right| {
        Ok(diff_two_profiles(stem, left, right))
    })
}

fn select_comparisons(
    profiles: Vec<PodDiffProfile>,
    opts: &DiffOptions,
    mut get_pair: impl FnMut(&str, &PodDiffProfile, &PodDiffProfile) -> Result<PodDiffPair>,
) -> Result<DiffView> {
    match (&opts.left, &opts.right) {
        (Some(l_sel), Some(r_sel)) => {
            let left = resolve_profile_selector(&profiles, l_sel)?;
            let right = resolve_profile_selector(&profiles, r_sel)?;
            let stem = left
                .workload_stem
                .clone()
                .unwrap_or_else(|| "explicit_pair".to_string());
            let pair = get_pair(&stem, left, right)?;
            Ok(DiffView {
                mode: "explicit".to_string(),
                pairs: vec![pair],
                unmatched_groups: Vec::new(),
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("Both <LEFT> and <RIGHT> pod selectors must be provided, or omit both for automatic replica baseline diff");
        }
        (None, None) => {
            let mut groups: BTreeMap<(String, String), Vec<PodDiffProfile>> = BTreeMap::new();
            for p in profiles {
                if is_dead_state(&p.pod_ref.state) {
                    continue;
                }
                let ns = p
                    .pod_ref
                    .pod_namespace
                    .clone()
                    .unwrap_or_else(|| "default".into());
                if opts.namespace.is_none() && ns == "kube-system" {
                    continue;
                }
                let Some(ref pname) = p.pod_ref.pod_name else {
                    continue;
                };
                if is_infra_name(pname) {
                    continue;
                }
                let Some(ref stem) = p.workload_stem else {
                    continue;
                };
                groups.entry((ns, stem.clone())).or_default().push(p);
            }

            let mut pairs = Vec::new();
            let mut unmatched_groups = Vec::new();
            for ((ns, stem), mut group) in groups {
                if group.len() < 2 {
                    unmatched_groups.push(format!("{ns}/{stem} (replicas={})", group.len()));
                    continue;
                }
                group.sort_by(|a, b| {
                    a.anomaly_score
                        .cmp(&b.anomaly_score)
                        .then_with(|| a.pod_ref.pod_name.cmp(&b.pod_ref.pod_name))
                });
                let baseline = group.remove(0);
                for target in group {
                    pairs.push(get_pair(&format!("{ns}/{stem}"), &baseline, &target)?);
                }
            }
            Ok(DiffView {
                mode: "auto_replicas".to_string(),
                pairs,
                unmatched_groups,
            })
        }
    }
}

pub fn synthesize_diff(reader: &AnalysisReader, opts: &DiffOptions) -> Result<DiffView> {
    let mut pod_filter = QueryFilter {
        all: true,
        node: opts.node.clone(),
        ..Default::default()
    };
    if let Some(ref ns) = opts.namespace {
        pod_filter.pod = None;
        let _ = ns;
    }
    let mut pods = reader.pods(&pod_filter)?;
    if let Some(ref ns) = opts.namespace {
        let nsl = ns.to_ascii_lowercase();
        pods.retain(|p| {
            p.pod_namespace
                .as_deref()
                .map(|s| s.to_ascii_lowercase() == nsl)
                .unwrap_or(false)
        });
    }
    {
        let mut by_key: HashMap<(String, String), PodView> = HashMap::new();
        for p in pods.drain(..) {
            let k = (p.node_name.clone(), p.pod_uid.clone());
            by_key
                .entry(k)
                .and_modify(|cur| {
                    let cand_rank = (
                        !is_dead_state(&p.state),
                        p.target_dump_count,
                        p.live_proc_count,
                    );
                    let cur_rank = (
                        !is_dead_state(&cur.state),
                        cur.target_dump_count,
                        cur.live_proc_count,
                    );
                    if cand_rank > cur_rank {
                        *cur = p.clone();
                    }
                })
                .or_insert(p);
        }
        pods = by_key.into_values().collect();
        pods.sort_by(|a, b| {
            a.node_name
                .cmp(&b.node_name)
                .then_with(|| a.pod_uid.cmp(&b.pod_uid))
        });
    }

    match (&opts.left, &opts.right) {
        (Some(l_sel), Some(r_sel)) => {
            let left_pod = resolve_pod_selector(&pods, l_sel)?;
            let right_pod = resolve_pod_selector(&pods, r_sel)?;
            let stem = left_pod
                .pod_name
                .as_deref()
                .and_then(derive_workload_stem)
                .unwrap_or_else(|| "explicit_pair".to_string());
            let pair = diff_two_pods(reader, &stem, &left_pod, &right_pod)?;
            Ok(DiffView {
                mode: "explicit".to_string(),
                pairs: vec![pair],
                unmatched_groups: Vec::new(),
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            anyhow::bail!("Both <LEFT> and <RIGHT> pod selectors must be provided, or omit both for automatic replica baseline diff");
        }
        (None, None) => {
            let mut groups: BTreeMap<(String, String), Vec<PodView>> = BTreeMap::new();
            for p in pods {
                if is_dead_state(&p.state) {
                    continue;
                }
                let ns = p.pod_namespace.clone().unwrap_or_else(|| "default".into());
                if opts.namespace.is_none() && ns == "kube-system" {
                    continue;
                }
                let Some(ref pname) = p.pod_name else {
                    continue;
                };
                if is_infra_name(pname) {
                    continue;
                }
                let Some(stem) = derive_workload_stem(pname) else {
                    continue;
                };
                groups.entry((ns, stem)).or_default().push(p);
            }

            let mut pairs = Vec::new();
            let mut unmatched_groups = Vec::new();
            for ((ns, stem), mut group) in groups {
                if group.len() < 2 {
                    unmatched_groups.push(format!("{ns}/{stem} (replicas={})", group.len()));
                    continue;
                }
                // Pick cleanest replica as baseline using drift + mismatch score
                let mut scored: Vec<(usize, String, PodView)> = Vec::new();
                for p in group.drain(..) {
                    let score = anomaly_score(reader, &p)?;
                    let pname = p.pod_name.clone().unwrap_or_default();
                    scored.push((score, pname, p));
                }
                scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let baseline = scored.remove(0).2;
                for (_, _, target) in scored {
                    let pair = diff_two_pods(reader, &format!("{ns}/{stem}"), &baseline, &target)?;
                    pairs.push(pair);
                }
            }
            Ok(DiffView {
                mode: "auto_replicas".to_string(),
                pairs,
                unmatched_groups,
            })
        }
    }
}

fn is_dead_state(state: &str) -> bool {
    let low = state.to_ascii_lowercase();
    low.contains("dead") || low.contains("terminat") || low.contains("exit")
}

fn is_infra_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.starts_with("coredns-")
        || low.starts_with("local-path-provisioner-")
        || low.starts_with("metrics-server-")
        || low.starts_with("svclb-")
}

/// Strip Kubernetes ReplicaSet/Pod or StatefulSet suffixes to group replicas.
pub fn derive_workload_stem(pod_name: &str) -> Option<String> {
    let parts: Vec<&str> = pod_name.split('-').collect();
    if parts.len() >= 3 {
        let pod_hash = parts[parts.len() - 1];
        let rs_hash = parts[parts.len() - 2];
        let is_rs_hash =
            (6..=12).contains(&rs_hash.len()) && rs_hash.chars().all(|c| c.is_ascii_alphanumeric());
        let is_5char_hash_with_digit = (5..=12).contains(&rs_hash.len())
            && rs_hash.chars().all(|c| c.is_ascii_alphanumeric())
            && rs_hash.chars().any(|c| c.is_ascii_digit());
        if ((4..=6).contains(&pod_hash.len())
            && pod_hash.chars().all(|c| c.is_ascii_alphanumeric())
            && is_rs_hash)
            || (is_5char_hash_with_digit
                && !pod_hash.is_empty()
                && pod_hash.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return Some(parts[..parts.len() - 2].join("-"));
        }
    }
    if parts.len() >= 2 {
        let tail = parts[parts.len() - 1];
        if (!tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))
            || (tail.len() == 5 && tail.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            return Some(parts[..parts.len() - 1].join("-"));
        }
    }
    None
}

fn resolve_pod_selector(pods: &[PodView], selector: &str) -> Result<PodView> {
    let sel_lower = selector.to_ascii_lowercase();
    if let Some(exact_uid) = pods
        .iter()
        .find(|p| p.pod_uid.eq_ignore_ascii_case(selector))
    {
        return Ok(exact_uid.clone());
    }
    let is_live_pod = |p: &PodView| -> bool {
        !is_dead_state(&p.state) && (p.live_proc_count > 0 || p.target_dump_count > 0)
    };
    let matches: Vec<&PodView> = pods
        .iter()
        .filter(|p| {
            let full_name = format!(
                "{}/{}",
                p.pod_namespace.as_deref().unwrap_or(""),
                p.pod_name.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            p.pod_uid.to_ascii_lowercase().starts_with(&sel_lower)
                || p.pod_name
                    .as_deref()
                    .is_some_and(|n| n.to_ascii_lowercase() == sel_lower)
                || full_name == sel_lower
        })
        .collect();
    if matches.len() == 1 {
        return Ok(matches[0].clone());
    }
    if matches.len() > 1 {
        let live: Vec<&PodView> = matches.iter().copied().filter(|p| is_live_pod(p)).collect();
        if live.len() == 1 {
            return Ok(live[0].clone());
        }
    }
    let substr: Vec<&PodView> = pods
        .iter()
        .filter(|p| {
            p.pod_name
                .as_deref()
                .is_some_and(|n| n.to_ascii_lowercase().contains(&sel_lower))
        })
        .collect();
    if substr.len() == 1 {
        return Ok(substr[0].clone());
    }
    if substr.len() > 1 {
        let live: Vec<&PodView> = substr.iter().copied().filter(|p| is_live_pod(p)).collect();
        if live.len() == 1 {
            return Ok(live[0].clone());
        }
    }
    anyhow::bail!(
        "Pod selector '{}' did not resolve uniquely (found {} exact, {} partial matches)",
        selector,
        matches.len(),
        substr.len()
    );
}

fn is_encrypted_or_locked_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    low.ends_with(".locked")
        || low.ends_with(".enc")
        || low.ends_with(".crypt")
        || low.ends_with(".encrypted")
        || low.ends_with(".ransom")
}

fn anomaly_score(reader: &AnalysisReader, pod: &PodView) -> Result<usize> {
    let drift = reader.drift(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    let secrets = reader.secrets(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        mismatch_only: true,
        ..Default::default()
    })?;
    let procs = reader.processes(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    let objs = reader
        .objects(&QueryFilter {
            all: true,
            pod: Some(pod.pod_uid.clone()),
            ..Default::default()
        })
        .unwrap_or_default();

    let mut score = 0usize;
    for d in &drift {
        if d.drift_kind == "modified_exec_vma" && d.path.starts_with("anon_exec:0x") {
            continue;
        }
        if d.backing_source == "vfs_residual"
            && !d.is_executable
            && d.decrypted_status.is_none()
            && !is_encrypted_or_locked_path(&d.path)
        {
            continue;
        }
        score += match d.drift_kind.as_str() {
            "memfd_fileless" => 100,
            "modified_exec_vma" => 80,
            "identity_mismatch" => 60,
            "host_socket_mount" => 50,
            "writable_container_artifact" => {
                if d.decrypted_status.is_some() || is_encrypted_or_locked_path(&d.path) {
                    80
                } else {
                    40
                }
            }
            _ => {
                if d.decrypted_status.is_some() || is_encrypted_or_locked_path(&d.path) {
                    80
                } else {
                    20
                }
            }
        };
    }

    score += secrets.len() * 50;

    for p in procs {
        if !p.comm.eq_ignore_ascii_case("pause") {
            score += 5;
        }
        if p.comm.starts_with("memfd:") {
            score += 80;
        }
        if let Ok(det) = reader.process_detail(&p.process_key) {
            if let Some(id) = det.identity_record {
                if id.get("is_shim_exec_child").and_then(Value::as_bool) == Some(true) {
                    score += 80;
                }
                let unlinked = id.get("exe_unlinked").and_then(Value::as_bool) == Some(true);
                let memfd_exe = id
                    .get("exe_path")
                    .and_then(Value::as_str)
                    .is_some_and(|e| e.contains("memfd:"));
                if unlinked || memfd_exe {
                    score += 80;
                }
            }
        }
    }

    let crypto_objs = objs
        .iter()
        .filter(|o| {
            let tn = o.type_name.as_deref().unwrap_or("");
            tn.contains("aes.")
                || tn.contains("gcm.")
                || tn.contains("crypto.key_schedule")
                || tn.contains("ChaCha20")
        })
        .count();
    score += (crypto_objs * 25).min(75);
    Ok(score)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcSig {
    process_key: String,
    host_pid: i64,
    pod_uid: Option<String>,
    comm: String,
    exe_path: Option<String>,
    argv0: Option<String>,
    stack_argv0: Option<String>,
    go_module_path: Option<String>,
    is_shim_exec_child: bool,
    exe_unlinked: bool,
}

fn collect_proc_sigs(reader: &AnalysisReader, pod: &PodView) -> Result<Vec<ProcSig>> {
    let pod_uid = normalize_pod_uid(Some(&pod.pod_uid));
    let procs: Vec<ProcessView> = reader
        .processes(&QueryFilter {
            all: true,
            node: Some(pod.node_name.clone()),
            ..Default::default()
        })?
        .into_iter()
        .filter(|p| {
            p.node_name == pod.node_name && normalize_pod_uid(p.pod_uid.as_deref()) == pod_uid
        })
        .collect();
    let mut out = Vec::new();
    for p in procs {
        if p.comm.eq_ignore_ascii_case("pause") {
            continue;
        }
        let mut sig = ProcSig {
            process_key: p.process_key.clone(),
            host_pid: p.host_pid,
            pod_uid: p.pod_uid.clone(),
            comm: p.comm.clone(),
            exe_path: None,
            argv0: None,
            stack_argv0: None,
            go_module_path: None,
            is_shim_exec_child: false,
            exe_unlinked: false,
        };
        if let Ok(det) = reader.process_detail(&p.process_key) {
            if let Some(id) = det.identity_record {
                sig.exe_path = id
                    .get("exe_path")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                sig.argv0 = id
                    .get("argv")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str)
                    .map(str::to_string);
                sig.stack_argv0 = id
                    .get("stack_argv")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str)
                    .map(str::to_string);
                sig.go_module_path = id
                    .get("go_module_path")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                sig.is_shim_exec_child = id
                    .get("is_shim_exec_child")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                sig.exe_unlinked = id
                    .get("exe_unlinked")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }
        }
        out.push(sig);
    }
    Ok(out)
}

fn normalized_exe_for_comparison(path: Option<&str>, pod_uid: Option<&str>) -> String {
    let Some(path) = path else {
        return String::new();
    };
    let Some(path_uid) = parse_pod_path(path).and_then(|p| p.pod_uid) else {
        return path.to_string();
    };
    if normalize_pod_uid(Some(&path_uid)) != normalize_pod_uid(pod_uid) {
        return path.to_string();
    }
    for marker in ["/var/lib/kubelet/pods/", "/kubelet/pods/"] {
        if let Some((prefix, rest)) = path.split_once(marker) {
            if let Some((_, suffix)) = rest.split_once('/') {
                return format!("{prefix}{marker}<own-pod-uid>/{suffix}");
            }
        }
    }
    path.to_string()
}

fn path_uid_conflicts(procs: &[ProcSig], side: &str) -> Vec<ProcessPathUidConflict> {
    procs
        .iter()
        .filter_map(|p| {
            let exe_path = p.exe_path.as_deref()?;
            let exe_path_pod_uid = parse_pod_path(exe_path)?.pod_uid?;
            let assigned_pod_uid = p.pod_uid.as_deref()?;
            if normalize_pod_uid(Some(&exe_path_pod_uid))
                == normalize_pod_uid(Some(assigned_pod_uid))
            {
                return None;
            }
            Some(ProcessPathUidConflict {
                side: side.to_string(),
                host_pid: p.host_pid,
                process_key: p.process_key.clone(),
                assigned_pod_uid: assigned_pod_uid.to_string(),
                exe_path_pod_uid,
                exe_path: exe_path.to_string(),
            })
        })
        .collect()
}

fn pod_ref(p: &PodView) -> PodRefSummary {
    PodRefSummary {
        node_name: p.node_name.clone(),
        pod_uid: p.pod_uid.clone(),
        pod_name: p.pod_name.clone(),
        pod_namespace: p.pod_namespace.clone(),
        state: p.state.clone(),
    }
}

fn diff_two_pods(
    reader: &AnalysisReader,
    stem: &str,
    left: &PodView,
    right: &PodView,
) -> Result<PodDiffPair> {
    let left_procs = collect_proc_sigs(reader, left)?;
    let right_procs = collect_proc_sigs(reader, right)?;
    let process_diffs = diff_processes(&left_procs, &right_procs);
    let mut process_path_uid_conflicts = path_uid_conflicts(&left_procs, "baseline");
    process_path_uid_conflicts.extend(path_uid_conflicts(&right_procs, "target"));
    let drift_diffs = diff_drift(reader, left, right)?;
    let go_object_diffs = diff_go_objects(reader, left, right)?;
    let goroutine_diffs = diff_goroutines(reader, left, right)?;
    let network_diffs = diff_network(reader, left, right)?;
    let credential_diffs = diff_credentials(reader, left, right)?;

    let total_differences = process_diffs.len()
        + drift_diffs.len()
        + go_object_diffs.len()
        + goroutine_diffs.left_only_funcs.len()
        + goroutine_diffs.right_only_funcs.len()
        + network_diffs.len()
        + credential_diffs.len();

    Ok(PodDiffPair {
        workload_stem: stem.to_string(),
        baseline: pod_ref(left),
        target: pod_ref(right),
        total_differences,
        process_diffs,
        process_path_uid_conflicts,
        drift_diffs,
        go_object_diffs,
        goroutine_diffs,
        network_diffs,
        credential_diffs,
    })
}

fn diff_processes(lprocs: &[ProcSig], rprocs: &[ProcSig]) -> Vec<ProcessDiffItem> {
    let mut diffs = Vec::new();
    let proc_key = |p: &ProcSig| -> (String, String, bool, Option<String>) {
        (
            p.comm.clone(),
            normalized_exe_for_comparison(p.exe_path.as_deref(), p.pod_uid.as_deref()),
            p.is_shim_exec_child,
            p.go_module_path.clone(),
        )
    };
    let mut r_matched = vec![false; rprocs.len()];
    for lp in lprocs {
        let lk = proc_key(lp);
        if let Some((idx, _)) = rprocs
            .iter()
            .enumerate()
            .find(|(i, rp)| !r_matched[*i] && proc_key(rp) == lk)
        {
            r_matched[idx] = true;
            continue;
        }
        diffs.push(ProcessDiffItem {
            kind: if lp.is_shim_exec_child {
                "shim_exec_child".into()
            } else if lp.exe_unlinked {
                "unlinked_process".into()
            } else {
                "extra_process".into()
            },
            side: "left_only".into(),
            host_pid: Some(lp.host_pid),
            comm: lp.comm.clone(),
            exe_path: lp.exe_path.clone(),
            go_module_path: lp.go_module_path.clone(),
            details: format!(
                "argv0={} stack_argv0={}",
                lp.argv0.as_deref().unwrap_or("-"),
                lp.stack_argv0.as_deref().unwrap_or("-"),
            ),
        });
    }
    for (idx, rp) in rprocs.iter().enumerate() {
        if r_matched[idx] {
            continue;
        }
        diffs.push(ProcessDiffItem {
            kind: if rp.is_shim_exec_child {
                "shim_exec_child".into()
            } else if rp.exe_unlinked {
                "unlinked_process".into()
            } else {
                "extra_process".into()
            },
            side: "right_only".into(),
            host_pid: Some(rp.host_pid),
            comm: rp.comm.clone(),
            exe_path: rp.exe_path.clone(),
            go_module_path: rp.go_module_path.clone(),
            details: format!(
                "argv0={} stack_argv0={}",
                rp.argv0.as_deref().unwrap_or("-"),
                rp.stack_argv0.as_deref().unwrap_or("-"),
            ),
        });
    }
    diffs
}

fn diff_drift_slices(ldrifts: &[DriftFileView], rdrifts: &[DriftFileView]) -> Vec<DriftDiffItem> {
    let key = |d: &DriftFileView| {
        (
            d.drift_kind.clone(),
            d.path.clone(),
            d.elf_classification.clone(),
            d.sha256.clone(),
            d.process_names(),
        )
    };
    let is_aslr_anon = |d: &DriftFileView| {
        d.drift_kind == "modified_exec_vma" && d.path.starts_with("anon_exec:0x")
    };
    let lset: BTreeSet<_> = ldrifts
        .iter()
        .filter(|d| !is_aslr_anon(d))
        .map(key)
        .collect();
    let rset: BTreeSet<_> = rdrifts
        .iter()
        .filter(|d| !is_aslr_anon(d))
        .map(key)
        .collect();
    let mut diffs = Vec::new();
    for (side, rows, other) in [
        ("left_only", ldrifts, &rset),
        ("right_only", rdrifts, &lset),
    ] {
        let mut seen = BTreeSet::new();
        for d in rows.iter().filter(|d| !is_aslr_anon(d)) {
            let signature = key(d);
            if !other.contains(&signature) && seen.insert(signature) {
                diffs.push(DriftDiffItem {
                    side: side.into(),
                    drift_kind: d.drift_kind.clone(),
                    path: d.path.clone(),
                    elf_classification: d.elf_classification.clone(),
                    sha256: d.sha256.clone(),
                    preview_text: d.preview_text.clone(),
                    process_names: d.process_names(),
                });
            }
        }
    }
    diffs
}

fn diff_drift(
    reader: &AnalysisReader,
    left: &PodView,
    right: &PodView,
) -> Result<Vec<DriftDiffItem>> {
    let ldrifts: Vec<DriftFileView> = reader.drift(&QueryFilter {
        all: true,
        pod: Some(left.pod_uid.clone()),
        ..Default::default()
    })?;
    let rdrifts: Vec<DriftFileView> = reader.drift(&QueryFilter {
        all: true,
        pod: Some(right.pod_uid.clone()),
        ..Default::default()
    })?;
    Ok(diff_drift_slices(&ldrifts, &rdrifts))
}

fn is_ephemeral_field_or_ptr(field_path: &str, val_str: &str) -> bool {
    let tail = field_path
        .rsplit('.')
        .next()
        .unwrap_or(field_path)
        .to_ascii_lowercase();
    if matches!(
        tail.as_str(),
        "address"
            | "pointer"
            | "ptr"
            | "sysfd"
            | "fd"
            | "goid"
            | "conn"
            | "pfd"
            | "mu"
            | "mutex"
            | "seed"
    ) || field_path.contains("canonMap.root")
    {
        return true;
    }
    if val_str.starts_with("<depth-limit:") {
        return true;
    }
    if let Some(hex) = val_str.strip_prefix("0x") {
        if hex.len() >= 8 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return true;
        }
    }
    false
}

fn normalize_diff_string(s: &str) -> String {
    if s.starts_with("func(") {
        if let Some((head, hex_part)) = s.rsplit_once(":0x") {
            if hex_part.len() >= 6 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return head.to_string();
            }
        }
    }
    s.to_string()
}

fn collect_leaf_fields(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Null => {}
        Value::Bool(b) => {
            if !is_ephemeral_field_or_ptr(prefix, "") {
                out.insert(prefix.to_string(), b.to_string());
            }
        }
        Value::Number(n) => {
            if !is_ephemeral_field_or_ptr(prefix, &n.to_string()) {
                out.insert(prefix.to_string(), n.to_string());
            }
        }
        Value::String(s) => {
            if !is_ephemeral_field_or_ptr(prefix, s) {
                out.insert(prefix.to_string(), normalize_diff_string(s));
            }
        }
        Value::Array(arr) => {
            let mut items = arr.clone();
            if items.iter().all(|x| x.get("key").is_some()) {
                items.sort_by(|a, b| {
                    let ka = a.get("key").map(Value::to_string).unwrap_or_default();
                    let kb = b.get("key").map(Value::to_string).unwrap_or_default();
                    ka.cmp(&kb)
                });
            }
            let s = serde_json::to_string(&items).unwrap_or_default();
            if !is_ephemeral_field_or_ptr(prefix, &s) {
                out.insert(prefix.to_string(), s);
            }
        }
        Value::Object(map) => {
            for (k, sub) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                collect_leaf_fields(&next, sub, out);
            }
        }
    }
}

fn extract_obj_fields(obj: &RuntimeObjectView) -> (Option<String>, BTreeMap<String, String>) {
    let mut fields = BTreeMap::new();
    let Some(ref det) = obj.detail else {
        return (None, fields);
    };
    let cat = det
        .get("category")
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(f) = det.get("fields") {
        collect_leaf_fields("", f, &mut fields);
    } else if let Some(e) = det.get("entries") {
        collect_leaf_fields("entries", e, &mut fields);
    } else if let Some(v) = det.get("value") {
        collect_leaf_fields("value", v, &mut fields);
    }
    (cat, fields)
}

fn clean_type_name(raw: Option<&str>) -> String {
    raw.unwrap_or("-")
        .trim_start_matches('*')
        .trim()
        .to_string()
}

fn is_diff_noise_type(tname: &str) -> bool {
    tname.starts_with("unique.uniqueMap[")
        || tname.starts_with("asn1.")
        || tname.starts_with("bisect.")
        || tname.starts_with("flate.")
        || tname.starts_with("chan ")
        || tname.starts_with("map.group[")
        || matches!(
            tname,
            "[32768]uint8"
                | "map[string]int"
                | "os.unixDirent"
                | "context.cancelCtx"
                | "context.timerCtx"
                | "http.bodyEOFSignal"
                | "http.contextKey"
                | "http.headerSorter"
                | "tls.atLeastReader"
                | "tls.finishedMsg"
        )
}

fn summarize_struct_fields(fields: &BTreeMap<String, String>) -> String {
    let preferred = [
        "serverName",
        "sni",
        "cipherSuite",
        "raddr",
        "laddr",
        "name",
        "path",
        "pattern",
        "addr",
    ];
    let mut picked = Vec::new();
    for key_tail in preferred {
        if let Some((k, v)) = fields.iter().find(|(k, v)| {
            k.rsplit('.').next() == Some(key_tail)
                && !v.is_empty()
                && *v != "0"
                && *v != "false"
                && v.len() <= 64
        }) {
            let short_k = k.rsplit('.').next().unwrap_or(k);
            picked.push(format!("{short_k}={v}"));
            if picked.len() >= 2 {
                break;
            }
        }
    }
    if picked.is_empty() {
        format!("{} fields", fields.len())
    } else {
        format!("{} ({} fields)", picked.join(", "), fields.len())
    }
}

fn collect_go_object_map(reader: &AnalysisReader, pod: &PodView) -> Result<GoObjectsByType> {
    let objs = reader.objects(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        detail: true,
        ..Default::default()
    })?;
    let mut by_type: GoObjectsByType = BTreeMap::new();
    for o in &objs {
        if is_runtime_boilerplate_object(&o.object_kind, o.type_name.as_deref()) {
            continue;
        }
        let tname = clean_type_name(o.type_name.as_deref());
        if is_diff_noise_type(&tname) {
            continue;
        }
        let (cat, fields) = extract_obj_fields(o);
        if !fields.is_empty() {
            by_type.entry(tname).or_default().push((cat, fields));
        }
    }
    Ok(by_type)
}

fn diff_go_object_maps(
    l_by_type: &GoObjectsByType,
    r_by_type: &GoObjectsByType,
) -> Vec<GoObjectFieldDiff> {
    let mut all_types: BTreeSet<String> = l_by_type.keys().cloned().collect();
    all_types.extend(r_by_type.keys().cloned());

    let mut diffs = Vec::new();
    for tname in all_types {
        if is_diff_noise_type(&tname) {
            continue;
        }
        let lvec = l_by_type.get(&tname).map(Vec::as_slice).unwrap_or(&[]);
        let rvec = r_by_type.get(&tname).map(Vec::as_slice).unwrap_or(&[]);
        let pair_count = lvec.len().min(rvec.len());
        for idx in 0..pair_count {
            let (ref cat, ref lf) = lvec[idx];
            let (ref rcat, ref rf) = rvec[idx];
            let eff_cat = cat.clone().or_else(|| rcat.clone());
            let path_prefix = if lvec.len() > 1 || rvec.len() > 1 {
                format!("[{idx}].")
            } else {
                String::new()
            };
            let mut keys: BTreeSet<&String> = lf.keys().collect();
            keys.extend(rf.keys());
            for k in keys {
                let lv = lf.get(k);
                let rv = rf.get(k);
                if lv != rv {
                    let side = match (lv, rv) {
                        (Some(_), Some(_)) => "changed",
                        (Some(_), None) => "left_only",
                        (None, Some(_)) => "right_only",
                        (None, None) => unreachable!(),
                    };
                    diffs.push(GoObjectFieldDiff {
                        type_name: tname.clone(),
                        category: eff_cat.clone(),
                        field_path: format!("{path_prefix}{k}"),
                        left_value: lv.cloned(),
                        right_value: rv.cloned(),
                        side: side.to_string(),
                    });
                }
            }
        }
        for (idx, (cat, rf)) in rvec.iter().enumerate().skip(pair_count) {
            let field_path = if rvec.len() > 1 {
                format!("[{idx}].<struct>")
            } else {
                "<struct>".into()
            };
            diffs.push(GoObjectFieldDiff {
                type_name: tname.clone(),
                category: cat.clone(),
                field_path,
                left_value: None,
                right_value: Some(summarize_struct_fields(rf)),
                side: "right_only".into(),
            });
        }
        for (idx, (cat, lf)) in lvec.iter().enumerate().skip(pair_count) {
            let field_path = if lvec.len() > 1 {
                format!("[{idx}].<struct>")
            } else {
                "<struct>".into()
            };
            diffs.push(GoObjectFieldDiff {
                type_name: tname.clone(),
                category: cat.clone(),
                field_path,
                left_value: Some(summarize_struct_fields(lf)),
                right_value: None,
                side: "left_only".into(),
            });
        }
    }
    diffs
}

fn diff_go_objects(
    reader: &AnalysisReader,
    left: &PodView,
    right: &PodView,
) -> Result<Vec<GoObjectFieldDiff>> {
    let l_by_type = collect_go_object_map(reader, left)?;
    let r_by_type = collect_go_object_map(reader, right)?;
    Ok(diff_go_object_maps(&l_by_type, &r_by_type))
}

fn diff_goroutines(
    reader: &AnalysisReader,
    left: &PodView,
    right: &PodView,
) -> Result<GoroutineDiffSummary> {
    let lg = reader.goroutines(&QueryFilter {
        all: true,
        pod: Some(left.pod_uid.clone()),
        ..Default::default()
    })?;
    let rg = reader.goroutines(&QueryFilter {
        all: true,
        pod: Some(right.pod_uid.clone()),
        ..Default::default()
    })?;
    let lfuncs: BTreeSet<String> = lg
        .goroutines
        .iter()
        .filter_map(|g| g.top_func_name.clone())
        .filter(|s| !s.is_empty())
        .collect();
    let rfuncs: BTreeSet<String> = rg
        .goroutines
        .iter()
        .filter_map(|g| g.top_func_name.clone())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(GoroutineDiffSummary {
        left_count: lg.goroutines.len(),
        right_count: rg.goroutines.len(),
        left_only_funcs: lfuncs.difference(&rfuncs).cloned().collect(),
        right_only_funcs: rfuncs.difference(&lfuncs).cloned().collect(),
    })
}

fn pod_network_signatures(
    reader: &AnalysisReader,
    pod: &PodView,
    known_pod_ips: &BTreeSet<String>,
) -> Result<BTreeMap<(String, String), String>> {
    let mut sigs = BTreeMap::new();
    let chains: Vec<ChainView> = reader.chains(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    for c in chains {
        if matches!(
            c.chain_kind.as_str(),
            "conntrack_snat_egress"
                | "intra_pod_loopback"
                | "intra_pod_unix"
                | "tls_egress_chain"
                | "cri_exec_chain"
                | "cri_control_chain"
        ) {
            let desc = c
                .dst_endpoint
                .clone()
                .or_else(|| c.payload_summary.clone())
                .unwrap_or_else(|| c.chain_kind.clone());
            sigs.insert(
                (c.chain_kind.clone(), desc.clone()),
                c.payload_summary.unwrap_or(desc),
            );
        }
    }
    let sessions: Vec<SessionBufferView> = reader.sessions(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    for s in sessions {
        if s.source_kind == "go_http_client" {
            let dest = s
                .host_header
                .clone()
                .or_else(|| s.path_or_uri.clone())
                .or_else(|| s.remote_endpoint.clone())
                .unwrap_or_else(|| "-".into());
            sigs.insert(
                ("outbound_http_client".into(), dest.clone()),
                format!(
                    "{} {}",
                    s.method_or_status.as_deref().unwrap_or("CLIENT"),
                    dest
                ),
            );
        }
    }
    // Check external sockets directly via PIDs of this Pod
    let procs = reader.processes(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    for p in procs {
        let net = reader.net(&QueryFilter {
            all: true,
            pid: Some(p.host_pid),
            ..Default::default()
        })?;
        for sk in net.sockets {
            if let (Some(dip), Some(dp)) = (normalize_ip(sk.dst_ip.as_deref()), sk.dst_port) {
                if dp > 0
                    && !dip.starts_with("127.")
                    && dip != "::1"
                    && !known_pod_ips.contains(&dip)
                {
                    let ep = format!("{dip}:{dp}");
                    sigs.insert(
                        ("external_socket".into(), ep.clone()),
                        format!("{} {} -> {}", p.comm, sk.protocol, ep),
                    );
                }
            }
        }
    }
    Ok(sigs)
}

fn diff_network_maps(
    lsigs: &BTreeMap<(String, String), String>,
    rsigs: &BTreeMap<(String, String), String>,
) -> Vec<NetworkDiffItem> {
    let mut diffs = Vec::new();
    for (k, v) in lsigs {
        if !rsigs.contains_key(k) {
            diffs.push(NetworkDiffItem {
                side: "left_only".into(),
                kind: k.0.clone(),
                summary: v.clone(),
            });
        }
    }
    for (k, v) in rsigs {
        if !lsigs.contains_key(k) {
            diffs.push(NetworkDiffItem {
                side: "right_only".into(),
                kind: k.0.clone(),
                summary: v.clone(),
            });
        }
    }
    diffs
}

fn diff_network(
    reader: &AnalysisReader,
    left: &PodView,
    right: &PodView,
) -> Result<Vec<NetworkDiffItem>> {
    let all_pods = reader.pods(&QueryFilter {
        all: true,
        ..Default::default()
    })?;
    let known_pod_ips: BTreeSet<String> = all_pods
        .iter()
        .filter_map(|p| normalize_ip(p.pod_ip.as_deref()))
        .collect();
    let lsigs = pod_network_signatures(reader, left, &known_pod_ips)?;
    let rsigs = pod_network_signatures(reader, right, &known_pod_ips)?;
    Ok(diff_network_maps(&lsigs, &rsigs))
}

fn diff_secret_maps(
    lmap: &BTreeMap<String, SecretLineageView>,
    rmap: &BTreeMap<String, SecretLineageView>,
) -> Vec<CredentialDiffItem> {
    let mut diffs = Vec::new();
    for (sig, s) in lmap {
        if !rmap.contains_key(sig) {
            let ac = s
                .basis
                .as_ref()
                .and_then(|b| b.get("anomaly_code"))
                .and_then(Value::as_str)
                .map(str::to_string);
            diffs.push(CredentialDiffItem {
                side: "left_only".into(),
                secret_id: s.secret_id.clone(),
                secret_kind: s.secret_kind.clone(),
                key_or_label: s.key_or_label.clone(),
                anomaly_code: ac,
                details: format!("sightings={}", s.sighting_count),
            });
        }
    }
    for (sig, s) in rmap {
        if !lmap.contains_key(sig) {
            let ac = s
                .basis
                .as_ref()
                .and_then(|b| b.get("anomaly_code"))
                .and_then(Value::as_str)
                .map(str::to_string);
            diffs.push(CredentialDiffItem {
                side: "right_only".into(),
                secret_id: s.secret_id.clone(),
                secret_kind: s.secret_kind.clone(),
                key_or_label: s.key_or_label.clone(),
                anomaly_code: ac,
                details: format!("sightings={}", s.sighting_count),
            });
        }
    }
    diffs
}

fn collect_pod_notable_secrets(
    reader: &AnalysisReader,
    pod: &PodView,
) -> Result<BTreeMap<String, SecretLineageView>> {
    let secs = reader.secrets(&QueryFilter {
        all: true,
        pod: Some(pod.pod_uid.clone()),
        ..Default::default()
    })?;
    let mut out = BTreeMap::new();
    for s in secs {
        let holder_mismatch = s
            .basis
            .as_ref()
            .and_then(|b| b.get("holder_mismatch"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_own_sa_jwt = s.secret_kind == "k8s_sa_jwt"
            && !holder_mismatch
            && s.jwt_pod_uid.as_deref() == Some(pod.pod_uid.as_str());
        if is_own_sa_jwt {
            continue;
        }
        let sig = format!("{}:{}", s.secret_kind, s.sha256_prefix);
        out.insert(sig, s);
    }
    Ok(out)
}

fn diff_credentials(
    reader: &AnalysisReader,
    left: &PodView,
    right: &PodView,
) -> Result<Vec<CredentialDiffItem>> {
    let lmap = collect_pod_notable_secrets(reader, left)?;
    let rmap = collect_pod_notable_secrets(reader, right)?;
    Ok(diff_secret_maps(&lmap, &rmap))
}
