//! Evaluate recorded behavior during analysis and read the persisted ATT&CK findings.
use crate::image_identity::manifest_digest;
use crate::{AnalysisReader, ChainView, QueryFilter};
use anyhow::{ensure, Context, Result};
use rusqlite::params;
use serde::{Deserialize, Serialize};
#[path = "attack_storage.rs"]
mod storage;
pub use storage::materialize_attack_results;
#[path = "attack_catalog.rs"]
mod catalog;
#[path = "attack_chains.rs"]
mod chains;
#[path = "attack_formula.rs"]
mod formula;
pub use formula::{
    archived_check, template_rules, validate_retained_trace, Evaluation, EvaluationOrigin, Operand,
};
#[path = "attack_local.rs"]
mod local;
#[path = "attack_operations.rs"]
mod operations;
#[path = "attack_patterns.rs"]
mod patterns;
pub use chains::{chains_from_records, AttackBehaviorChain, ChainPivot, ChainStage};
pub use formula::{account_checks, saved_chain_observation};
pub use operations::{
    requirements as operation_requirements, stored_operation_checks, stored_operation_matches,
};
pub use patterns::{local_requirement, requirements, Check};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Technique {
    #[serde(deserialize_with = "storage::read_label")]
    pub id: storage::RuleLabel,
    #[serde(deserialize_with = "storage::read_label")]
    pub name: storage::RuleLabel,
    #[serde(deserialize_with = "storage::read_label")]
    pub definition_version: storage::RuleLabel,
    #[serde(deserialize_with = "storage::read_label")]
    pub url: storage::RuleLabel,
}

const DISCOVERY: Technique = Technique {
    id: "T1613",
    name: "Container and Resource Discovery",
    definition_version: "1.1",
    url: "https://attack.mitre.org/versions/v20/techniques/T1613/",
};
const IMAGE: Technique = Technique {
    id: "T1612",
    name: "Build Image on Host",
    definition_version: "2.0",
    url: "https://attack.mitre.org/versions/v20/techniques/T1612/",
};
const CRON: Technique = Technique {
    id: "T1053.003",
    name: "Cron",
    definition_version: "1.3",
    url: "https://attack.mitre.org/versions/v20/techniques/T1053/003/",
};
const CRON_JOB: Technique = Technique {
    id: "T1053.007",
    name: "Container Orchestration Job",
    definition_version: "1.4",
    url: "https://attack.mitre.org/versions/v20/techniques/T1053/007/",
};

const DEPLOY: Technique = Technique {
    id: "T1610",
    name: "Deploy Container",
    definition_version: "2.0",
    url: "https://attack.mitre.org/versions/v20/techniques/T1610/",
};

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingStatus {
    Observed,
    InsufficientEvidence,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AttackMapping {
    pub technique: Technique,
    pub status: MappingStatus,
    pub behavior: String,
    #[serde(deserialize_with = "storage::read_label")]
    pub limitation: storage::RuleLabel,
    pub run_id: String,
    pub node: String,
    pub boot_id: Option<String>,
    pub pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub built_image_used_by_pod: Option<bool>,
    pub evidence_ids: Vec<String>,
    pub conditions: Vec<Check>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basis: Option<Value>,
}

pub const SUPPORTED: &[Technique] = catalog::ALL;
pub fn technique(id: &str) -> Option<Technique> {
    SUPPORTED.iter().find(|t| t.id == id).copied()
}
pub fn validate_image_digest(value: &str) -> Option<&str> {
    manifest_digest(value)
}
pub fn native_rule(id: &str) -> bool {
    !requirements(id).is_empty()
}

use MappingStatus::{InsufficientEvidence, Observed};

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str().filter(|s| !s.is_empty())
}

fn list_identity(
    node: &str,
    pod: Option<&str>,
    b: &Value,
) -> Option<(String, String, String, u64, u64)> {
    Some((
        node.into(),
        pod?.into(),
        field(b, "response_audit_id")?.into(),
        b["request_address"].as_u64()?,
        b["response_address"].as_u64()?,
    ))
}

// A runtime digest can describe a manifest or an image configuration. Keep its role
// and Pod identity when attaching an image match to a particular host build.
type ImageKey<'a> = (&'a str, &'a str, &'a str, &'a str);

fn image_key<'a>(chain: &'a ChainView, image: &'a Value) -> Option<ImageKey<'a>> {
    let role = match field(image, "digest_kind") {
        Some("config") | None => "config",
        Some("manifest") => "manifest",
        _ => return None,
    };
    image["pod_status_record"].as_i64()?;
    Some((
        chain.src_node.as_deref()?,
        chain.dst_pod_uid.as_deref()?,
        field(image, "digest").and_then(manifest_digest)?,
        role,
    ))
}

struct DeployedTask {
    basis: Value,
    inputs: Value,
}

impl AnalysisReader {
    fn attack_boots(&self) -> Result<BTreeMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT node_name, min(boot_id) FROM capture_nodes GROUP BY node_name
                      HAVING count(DISTINCT boot_id)=1 AND count(boot_id)=count(*) AND min(boot_id)<>''")?;
        let boots = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(boots)
    }
    pub fn saved_task_check(&self, node: &str, boot: &str, key: &str) -> Result<Check> {
        let (conn, _) = self
            .evidence_node(node, Some(boot))?
            .context("No unique capture for this process")?;
        local::captured_check(conn, node, boot, key)
    }
    fn evidence_node(
        &self,
        node: &str,
        boot: Option<&str>,
    ) -> Result<Option<(&rusqlite::Connection, &crate::reader::DbCapabilities)>> {
        if self.sub_nodes.is_empty() {
            let matches_run: bool = self.conn.query_row(
                "SELECT count(*)=1 AND count(CASE WHEN node_name=?1 AND boot_id IS ?2 THEN 1 END)=1 FROM analysis_runs",
                params![node, boot],
                |r| r.get(0),
            )?;
            let matches_capture_node = if !matches_run && self.caps.has_table("capture_nodes") {
                self.conn.query_row(
                    "SELECT count(*)=1 AND count(CASE WHEN boot_id IS ?2 THEN 1 END)=1 FROM capture_nodes WHERE node_name=?1",
                    params![node, boot],
                    |r| r.get(0),
                )?
            } else {
                false
            };
            return Ok((matches_run || matches_capture_node).then_some((&self.conn, &self.caps)));
        }
        let mut nodes = self.sub_nodes.iter().filter(|s| s.node_name == node);
        let Some(handle) = nodes.next() else {
            return Ok(None);
        };
        if nodes.next().is_some() {
            return Ok(None);
        }
        let matches: bool = handle.conn.query_row(
            "SELECT count(*)=1 AND count(CASE WHEN node_name=?1 AND boot_id=?2 THEN 1 END)=1 FROM analysis_runs",params![node,boot],|r|r.get(0))?;
        Ok(matches.then_some((&handle.conn, &handle.caps)))
    }
    fn matched_go_task(&self, node: &str, chain: &ChainView, b: &Value) -> Result<bool> {
        let Some((conn, caps)) = self.evidence_node(node, field(b, "boot_id"))? else {
            return Ok(false);
        };
        if !caps.has_col("processes", "node_name") {
            return Ok(false);
        }
        let found=conn.query_row("SELECT count(*)=1 FROM processes WHERE node_name=?1 AND (process_key=?2 OR process_key=?1||':'||?2) AND target_id=?3
            AND pod_uid=?4 AND host_pid=?5 AND starttime_ticks>0 AND match_status='matched' AND (core_input_id='core:'||target_id OR core_input_id=?1||':core:'||target_id)",
            params![node,field(b,"process_key"),field(b,"target_id"),chain.dst_pod_uid,chain.dst_pid],|r|r.get(0))?;
        Ok(found)
    }

    fn deployed_task(
        &self,
        node: &str,
        uid: &str,
        boot: Option<&str>,
    ) -> Result<Option<DeployedTask>> {
        let Some((conn, caps)) = self.evidence_node(node, boot)? else {
            return Ok(None);
        };
        if !caps.has_table("pod_inventory") || !caps.has_col("processes", "node_name") {
            return Ok(None);
        }
        let mut stmt = conn.prepare(
            "SELECT p.process_key,p.host_pid,p.starttime_ticks,p.container_id,p.core_input_id,p.comm,
                    i.pod_name,i.pod_namespace,p.cgroup_path,i.pause_pid,p.match_status,p.target_id
             FROM processes p JOIN pod_inventory i ON i.node_name=p.node_name AND i.pod_uid=p.pod_uid
             WHERE p.node_name=?1 AND p.pod_uid=?2 AND i.pause_pid IS NOT NULL AND p.host_pid<>i.pause_pid
               AND p.host_pid>0 AND p.starttime_ticks>0 AND p.match_status='matched'
               AND (p.core_input_id='core:'||p.target_id OR p.core_input_id=p.node_name||':core:'||p.target_id OR (p.target_id IS NULL AND p.core_input_id='core:'||p.host_pid||':'||p.starttime_ticks)) AND p.container_id<>'' AND p.cgroup_path<>'' ORDER BY p.process_key"
        )?;
        let mut rows = stmt.query(params![node, uid])?;
        while let Some(row) = rows.next()? {
            let cgroup: String = row.get(8)?;
            if rrudrok_core::elf_core::extract_pod_uid_from_cgroup(&cgroup).as_deref() != Some(uid)
            {
                continue;
            }
            let target = row.get::<_, Option<String>>(11)?;
            let pid: i64 = row.get(1)?;
            let start: i64 = row.get(2)?;
            let key = target.unwrap_or_else(|| format!("{pid}:{start}"));
            let inputs = serde_json::json!({"pause_pid":row.get::<_,i64>(9)?,"match_status":row.get::<_,String>(10)?,
                "cgroup_pod_uid":rrudrok_core::elf_core::extract_pod_uid_from_cgroup(&cgroup),"expected_core":format!("core:{key}"),"expected_node_core":format!("{node}:core:{key}")});
            return Ok(Some(DeployedTask {
                inputs,
                basis: serde_json::json!({
                    "process_key": row.get::<_,String>(0)?, "pid":row.get::<_,i64>(1)?,
                    "start_ticks":row.get::<_,i64>(2)?, "container_id":row.get::<_,String>(3)?,
                    "core":row.get::<_,String>(4)?, "comm":row.get::<_,Option<String>>(5)?,
                    "pod_name":row.get::<_,Option<String>>(6)?, "namespace":row.get::<_,Option<String>>(7)?,
                    "cgroup":cgroup,"pod_uid":uid
                }),
            }));
        }
        Ok(None)
    }

    fn deployed_task_in_cluster(
        &self,
        audit_node: &str,
        boots: &BTreeMap<String, String>,
        uid: &str,
    ) -> Result<Option<(String, DeployedTask)>> {
        if !boots.contains_key(audit_node)
            || self
                .evidence_node(audit_node, boots.get(audit_node).map(String::as_str))?
                .is_none()
            || !self.caps.has_table("pod_inventory")
        {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT node_name FROM pod_inventory WHERE pod_uid=?1
             UNION SELECT node_name FROM processes WHERE pod_uid=?1",
        )?;
        let nodes = stmt
            .query_map([uid], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let [node] = nodes.as_slice() else {
            return Ok(None);
        };
        if !boots.contains_key(node) {
            return Ok(None);
        }
        Ok(self
            .deployed_task(node, uid, boots.get(node).map(String::as_str))?
            .map(|mut task| {
                task.inputs["workload_node_count"] = nodes.len().into();
                (node.clone(), task)
            }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_saved_non_op(
        &self,
        kind: &str,
        row_node: &str,
        audit_node: &str,
        row_boot: Option<&str>,
        db_dst_pod_uid: Option<&str>,
        db_dst_pid: Option<i64>,
        row_pod_name: Option<&str>,
        stored: &Value,
    ) -> Result<Vec<Check>> {
        let chain = ChainView {
            chain_id: String::new(),
            scope: String::new(),
            chain_kind: kind.to_owned(),
            src_node: Some(row_node.to_owned()),
            src_pod_uid: None,
            src_pod_name: None,
            src_pod_state: None,
            src_pid: None,
            src_comm: None,
            src_runtime_actor: None,
            src_fd: None,
            src_endpoint: None,
            service_vip: None,
            dst_node: Some(row_node.to_owned()),
            dst_pod_uid: db_dst_pod_uid.map(str::to_owned),
            dst_pod_name: row_pod_name.map(str::to_owned),
            dst_pod_state: None,
            dst_pid: db_dst_pid,
            dst_comm: None,
            dst_runtime_actor: None,
            dst_fd: None,
            dst_endpoint: None,
            data_artifacts: Vec::new(),
            correlation_ids: Vec::new(),
            payload_summary: None,
            confidence: String::new(),
            basis: Some(stored.clone()),
        };
        Ok(match kind {
            "host_image_build_chain" => patterns::build(stored, row_boot),
            "k8s_controller_chain" => patterns::owners(&chain, stored),
            "host_cron_chain" => patterns::cron(stored, row_boot),
            "go_k8s_pod_list" => {
                let capture = if self.sub_nodes.is_empty() {
                    Some(self.conn.query_row(
                        "SELECT run_id FROM analysis_runs LIMIT 1",
                        [],
                        |r| r.get::<_, String>(0),
                    )?)
                } else {
                    let mut runs = self.sub_nodes.iter().filter(|s| s.node_name == row_node);
                    let one = runs.next();
                    if runs.next().is_none() {
                        one.and_then(|s| {
                            s.conn
                                .query_row("SELECT run_id FROM analysis_runs LIMIT 1", [], |r| {
                                    r.get::<_, String>(0)
                                })
                                .ok()
                        })
                    } else {
                        None
                    }
                };
                let task_matches = self.matched_go_task(row_node, &chain, stored)?;
                patterns::list(&chain, stored, row_boot, capture.as_deref(), task_matches)
            }
            "k8s_pod_created" => {
                let task = match field(stored, "object_uid") {
                    Some(uid) => self
                        .deployed_task_in_cluster(audit_node, &self.attack_boots()?, uid)?
                        .filter(|(node, _)| node == row_node)
                        .map(|(_, task)| task),
                    None => None,
                };
                patterns::deployment(&chain, stored, task.as_ref(), row_boot)
            }
            _ => Vec::new(),
        })
    }

    pub fn attack_chains(
        &self,
        filter: &QueryFilter,
        malicious_images: &[String],
    ) -> Result<Vec<AttackBehaviorChain>> {
        anyhow::ensure!(
            self.caps.has_table("attack_behavior_chains"),
            "This catalog has no saved ATT&CK chains. Open a legacy catalog with a saved evaluation."
        );
        storage::read_chains(self, filter, malicious_images)
    }

    pub fn attack_mappings(
        &self,
        filter: &QueryFilter,
        technique: Option<&str>,
    ) -> Result<Vec<AttackMapping>> {
        self.attack_mappings_with_images(filter, technique, &[])
    }
    /// Version 10 bundles retain the reporting-time evidence and the exact evaluation.
    pub fn attack_mappings_with_images(
        &self,
        filter: &QueryFilter,
        technique: Option<&str>,
        malicious_images: &[String],
    ) -> Result<Vec<AttackMapping>> {
        anyhow::ensure!(
            self.caps.has_table("attack_findings"),
            "This catalog has no saved ATT&CK findings. Open a legacy catalog with a saved evaluation."
        );
        storage::read_findings(self, filter, technique, malicious_images)
    }

    fn evaluate_attack_mappings(
        &self,
        filter: &QueryFilter,
        technique: Option<&str>,
        malicious_images: &[String],
        include_insufficient: bool,
    ) -> Result<Vec<AttackMapping>> {
        fn require_pack(
            dir: &std::path::Path,
            conn: &rusqlite::Connection,
            caps: &crate::reader::DbCapabilities,
        ) -> Result<()> {
            if caps.has_col("record_refs", "path")
                && conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM record_refs WHERE path='records/details.jsonl')",
                    [],
                    |r| r.get::<_, bool>(0),
                )?
            {
                crate::result_store::read_range(conn, dir, "records/details.jsonl", 0, 1)
                    .context("Missing required evidence pack records/details.jsonl")?;
            }
            Ok(())
        }
        require_pack(&self.out_dir, &self.conn, &self.caps)?;
        for sub in &self.sub_nodes {
            require_pack(&sub.dir, &sub.conn, &sub.caps)?;
        }
        ensure!(
            malicious_images
                .iter()
                .all(|s| manifest_digest(s).is_some()),
            "Expected a canonical sha256 manifest digest."
        );
        let selected = technique.map(str::to_ascii_uppercase);
        if let Some(id) = selected.as_deref() {
            ensure!(self::technique(id).is_some(), "Unknown technique {id}.");
        }
        let kinds = [
            "k8s_pod_created",
            "host_image_build_chain",
            "runtime_image_match",
            "host_cron_chain",
            "k8s_controller_chain",
            "go_k8s_pod_list",
            "k8s_pod_list_audit",
            "k8s_resource_operation",
            "linux_account_event",
            "linux_password_pattern",
            "audited_file_change",
            "similar_account_creation",
            "audited_service_probe",
            "sampled_link_pressure",
            "terminal_image_start",
            "registry_manifest_put",
            "audit_policy_reduced",
        ];
        ensure!(self.caps.has_table("cross_layer_chains"), "This analysis database has no cross-layer evidence table; ATT&CK mapping is unavailable.");
        let run_id: String = self
            .conn
            .query_row("SELECT run_id FROM analysis_runs LIMIT 1", [], |r| r.get(0))
            .context("Cannot identify the analysis run for ATT&CK evidence")?;
        let boots = self.attack_boots()?;
        let mut captures = BTreeMap::new();
        for sub in &self.sub_nodes {
            let run: String =
                sub.conn
                    .query_row("SELECT run_id FROM analysis_runs LIMIT 1", [], |r| r.get(0))?;
            captures
                .entry(sub.node_name.as_str())
                .or_insert_with(Vec::new)
                .push(run);
        }
        let chains = self.chains_by_stored_kind(
            &QueryFilter {
                all: true,
                offset: 0,
                detail: true,
                node: None,
                ..filter.clone()
            },
            &kinds,
        )?;
        let mut image_matches = BTreeMap::<ImageKey<'_>, Vec<String>>::new();
        for row in chains
            .iter()
            .filter(|r| r.chain_kind == "runtime_image_match")
        {
            if let Some(key) = row.basis.as_ref().and_then(|b| image_key(row, b)) {
                image_matches
                    .entry(key)
                    .or_default()
                    .push(row.chain_id.clone());
            }
        }
        // A merged result prefixes chain IDs. Resolve the original audit event in this node.
        let audit_ids: BTreeMap<_, _> = chains
            .iter()
            .filter(|r| r.chain_kind == "k8s_pod_list_audit")
            .filter_map(|r| {
                Some((
                    (
                        r.src_node.as_deref()?,
                        field(r.basis.as_ref()?, "audit_id")?,
                    ),
                    &r.chain_id,
                ))
            })
            .collect();
        let mut results = Vec::new();
        let mut confirmed_lists = std::collections::BTreeSet::new();
        for chain in &chains {
            let b = chain.basis.as_ref().unwrap_or(&Value::Null);
            let Some(node) = chain.src_node.as_deref() else {
                continue;
            };
            if chain.dst_node.as_deref().is_some_and(|n| n != node) {
                continue;
            }
            let boot = boots.get(node).map(String::as_str);
            let capture = if self.sub_nodes.is_empty() {
                Some(run_id.as_str())
            } else {
                captures.get(node).and_then(|xs| match xs.as_slice() {
                    [one] => Some(one.as_str()),
                    _ => None,
                })
            };
            let mut evidence_ids = vec![chain.chain_id.clone()];
            let mut used = None;
            let mut details = b.clone();
            if let Some(boot_id) = boot {
                operations::known_image(
                    chain,
                    b,
                    boot_id,
                    &run_id,
                    selected.as_deref(),
                    filter,
                    malicious_images,
                    &mut results,
                );
                operations::map(
                    chain,
                    b,
                    boot_id,
                    &run_id,
                    selected.as_deref(),
                    filter,
                    &mut results,
                );
            }
            let mut target_node = node.to_owned();
            let mut target_boot = boot;
            let (tech, conditions, behavior, limit) = match chain.chain_kind.as_str() {
                "host_image_build_chain" if b["local_build_event"].is_object() => {
                    let checks = patterns::build(b, boot);
                    if checks.iter().all(|check| check.met) {
                        if let Some(key) = patterns::pod_uses_build(chain, b) {
                            used = Some(true);
                            if let Some(ids) = image_matches.get(&key) {
                                evidence_ids.extend_from_slice(ids);
                            }
                        }
                    }
                    (IMAGE, checks,
                     "Recovered a host journal record for an image build.",
                     "The build record does not identify the requesting person or intent.")
                }
                "k8s_controller_chain" if b["pod_to_controller"].as_array()
                    .is_some_and(|path| path.iter().any(|owner| owner["kind"] == "CronJob")) => (
                    CRON_JOB, patterns::owners(chain, b),
                    "Recovered Kubernetes owner references for a CronJob.",
                    "Ownership does not identify the scheduler or the command outcome."
                ),
                "host_cron_chain" if b["source"]["type"] == "cron_journal" || b["source"] == "kernel_parent" => (
                    CRON, patterns::cron(b, boot),
                    "Recovered a cron journal record or a live parent and child.",
                    "Dispatch does not identify the schedule entry or prove the command outcome."
                ),
                "go_k8s_pod_list" if b["source"] == "go_response_and_apiserver_audit" => {
                    let task_matches = self.matched_go_task(node, chain, b)?;
                    let checks = patterns::list(chain, b, boot, capture, task_matches);
                    if checks.iter().all(|check| check.met) {
                        if let Some(id) = field(b, "response_audit_id").and_then(|id| audit_ids.get(&(node, id))) {
                            evidence_ids.push((*id).clone());
                        }
                    }
                    (DISCOVERY, checks,
                     "Compared the Go client's Pod-list request and response with the API server event.",
                     "A successful list does not identify intent or later use of the response.")
                }
                "k8s_pod_created" => {
                    let matched = match field(b, "object_uid") {
                        Some(uid) => self.deployed_task_in_cluster(node, &boots, uid)?,
                        None => None,
                    };
                    let (wnode, wboot, task) = match matched {
                        Some((wnode, task)) => {
                            let wboot = boots.get(&wnode).map(String::as_str);
                            (wnode, wboot, Some(task))
                        }
                        None => (node.to_owned(), boot, None),
                    };
                    let checks = patterns::deployment(chain, b, task.as_ref(), wboot);
                    if let Some(task) = task {
                        if let Some(key) = field(&task.basis, "process_key") {
                            evidence_ids.push(key.to_owned());
                        }
                        if wnode != node {
                            details["audit_node"] = node.into();
                            if let Some(ab) = boot {
                                details["audit_boot_id"] = ab.into();
                            }
                        }
                        details["workload_task"] = task.basis;
                    }
                    target_node = wnode;
                    target_boot = wboot;
                    (DEPLOY, checks,
                     "Compared the Pod creation event with a captured container process.",
                     "The audit identifies the submitting account. Deployment intent is unknown.")
                }
                _ => continue,
            };
            if filter
                .node
                .as_deref()
                .is_some_and(|n| !target_node.to_lowercase().contains(&n.to_lowercase()))
            {
                continue;
            }
            if selected.as_deref().is_some_and(|id| id != tech.id) {
                continue;
            }
            let status = if conditions.iter().all(|c| c.met) {
                Observed
            } else {
                InsufficientEvidence
            };
            if status == InsufficientEvidence
                && !(include_insufficient || selected.is_some() && filter.detail)
            {
                continue;
            }
            // A build is node-scoped until this exact image is linked to its consuming Pod.
            let pod = if tech.id == IMAGE.id && used != Some(true) {
                None
            } else {
                chain.dst_pod_uid.clone()
            };
            if filter.pod.is_some() && pod.is_none() {
                continue;
            }
            if tech.id == DISCOVERY.id && status == Observed {
                if let Some(key) = list_identity(&target_node, pod.as_deref(), &details) {
                    confirmed_lists.insert(key);
                }
            }
            results.push(AttackMapping {
                technique: tech,
                status,
                behavior: behavior.into(),
                limitation: limit,
                run_id: run_id.clone(),
                node: target_node,
                boot_id: target_boot.map(str::to_owned),
                pod_name: pod.as_ref().and(chain.dst_pod_name.clone()),
                pod_uid: pod,
                built_image_used_by_pod: used,
                evidence_ids,
                conditions,
                basis: filter.detail.then_some(details),
            });
        }
        let mut local_rows = Vec::new();
        local::collect(
            self,
            &QueryFilter {
                detail: true,
                ..filter.clone()
            },
            selected.as_deref(),
            &run_id,
            &boots,
            &mut local_rows,
        )?;
        for mut row in local_rows {
            if row.technique.id == DISCOVERY.id
                && row
                    .basis
                    .as_ref()
                    .and_then(|b| list_identity(&row.node, row.pod_uid.as_deref(), b))
                    .is_some_and(|k| confirmed_lists.contains(&k))
            {
                continue;
            }
            if !filter.detail {
                row.basis = None
            }
            results.push(row)
        }
        if selected.as_deref().is_none_or(|id| id == "T1136")
            && filter.target_id.is_none()
            && self.caps.has_table("api_usage_records")
            && self.caps.has_table("session_buffers")
        {
            let chains = self.account_chains(&QueryFilter {
                all: true,
                node: filter.node.clone(),
                ..Default::default()
            })?;
            {
                let t1136 = self::technique("T1136").expect("registered technique");
                for ch in chains.into_iter().filter(|c| {
                    c.serviceaccount_creation == "named_request_with_201_response"
                        && c.relation == "named_create_and_token_use_memory_correlation"
                }) {
                    let Some(src_pod) = ch.source_request.pod_uid.as_deref() else {
                        continue;
                    };
                    let Some(dst_pod) = ch.new_account_request.pod_uid.as_deref() else {
                        continue;
                    };
                    if let Some(pq) = filter.pod.as_deref() {
                        if !crate::reader::matches_pod_filter(
                            pq,
                            Some(src_pod),
                            ch.source_request.pod_name.as_deref(),
                            Some(&ch.namespace),
                        ) {
                            continue;
                        }
                    }
                    if filter.pid.is_some_and(|p| p != ch.source_request.host_pid) {
                        continue;
                    }
                    let node = ch.source_request.node_name.clone();
                    let Some(boot) = boots
                        .get(&node)
                        .filter(|b| **b == ch.source_request.boot_id)
                        .cloned()
                    else {
                        continue;
                    };
                    let basis_val = serde_json::json!({
                        "pattern": "k8s_serviceaccount_memory_chain",
                        "observed_behavior": "소스 파드 메모리에서 새 ServiceAccount 생성 요청과 HTTP 201 응답을 복원했고 후속 파드가 생성된 계정 토큰을 사용했습니다.",
                        "namespace": ch.namespace,
                        "service_account": format!("{}/{}", ch.namespace, ch.new_account_candidate),
                        "source_account": ch.source_account,
                        "source_pod_uid": src_pod,
                        "downstream_pod_uid": dst_pod,
                        "source_request_id": ch.source_request.request_id,
                        "new_account_request_id": ch.new_account_request.request_id,
                        "token_id": ch.new_account_request.token_id,
                        "request_address": ch.source_request.request_address,
                        "response_address": ch.source_request.response_address,
                        "pid": ch.source_request.host_pid,
                    });
                    let conditions = formula::account_checks(&ch, &basis_val);
                    if conditions.iter().any(|c| !c.met) {
                        continue;
                    }
                    results.push(AttackMapping {
                        technique: t1136,
                        status: Observed,
                        behavior: "Recovered ServiceAccount creation (HTTP 201) from source Pod memory correlated with subsequent token use by another Pod.".into(),
                        limitation: "Token cryptographic signature and exact creation-to-use ordering are not proven from memory alone.",
                        run_id: run_id.clone(),
                        node,
                        boot_id: Some(boot),
                        pod_uid: Some(src_pod.to_owned()),
                        pod_name: ch.source_request.pod_name.clone(),
                        built_image_used_by_pod: None,
                        evidence_ids: vec![
                            ch.source_request.request_id,
                            ch.new_account_request.token_id,
                            ch.new_account_request.request_id,
                        ],
                        conditions,
                        basis: filter.detail.then_some(basis_val),
                    });
                }
            }
        }
        results.sort_by(|a, b| {
            (&a.status, a.technique.id, &a.node, &a.evidence_ids[0]).cmp(&(
                &b.status,
                b.technique.id,
                &b.node,
                &b.evidence_ids[0],
            ))
        });
        Ok(results
            .into_iter()
            .skip(filter.offset)
            .take(filter.effective_limit())
            .collect())
    }
}
