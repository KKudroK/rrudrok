//! Read-only mappings from recorded behavior to Enterprise ATT&CK techniques.
use crate::image_identity::manifest_digest;
use crate::{AnalysisReader, ChainView, QueryFilter};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Technique {
    pub id: &'static str,
    pub name: &'static str,
    pub definition_version: &'static str,
    pub url: &'static str,
}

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

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MappingStatus {
    Observed,
    InsufficientEvidence,
}

#[derive(Debug, Serialize)]
pub struct AttackMapping {
    pub technique: Technique,
    pub status: MappingStatus,
    pub behavior: String,
    pub limitation: &'static str,
    pub run_id: String,
    pub node: String,
    pub boot_id: Option<String>,
    pub pod_uid: Option<String>,
    pub evidence_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basis: Option<Value>,
}

struct Decision(Technique, MappingStatus, String, &'static str);
use MappingStatus::{InsufficientEvidence, Observed};

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str().filter(|s| !s.is_empty())
}

fn same_boot(value: &Value, boot: Option<&str>) -> bool {
    field(value, "boot_id").is_some_and(|id| Some(id) == boot)
}

fn image_build(basis: &Value, boot: Option<&str>) -> Decision {
    let event = &basis["local_build_event"];
    if basis["source"] == "podman_journal"
        && same_boot(event, boot)
        && field(event, "file_id").is_some()
        && event["entry_offset"].is_u64()
        && event["realtime_usec"].is_u64()
    {
        if let Some(digest) = field(event, "config_digest").and_then(manifest_digest) {
            return Decision(
                IMAGE,
                Observed,
                format!("Podman completed a local build of {digest}."),
                "The build record does not identify the requesting person or their intent.",
            );
        }
    }
    Decision(IMAGE, InsufficientEvidence, "Image-related artifacts were linked.".into(),
        "A same-boot Podman build completion with an image identity and journal location is missing.")
}

fn cron(chain: &ChainView, basis: &Value, boot: Option<&str>) -> Decision {
    if basis["source"]["type"] == "cron_journal" && same_boot(basis, boot) {
        let source = &basis["source"];
        let recorded = basis["offset_and_realtime_usec"]
            .as_array()
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry[0].is_u64() && entry[0] == source["offset"] && entry[1].is_u64()
                })
            });
        if let (true, Some(user), Some(command)) = (
            recorded && field(source, "file_id").is_some(),
            field(basis, "user"),
            field(basis, "command"),
        ) {
            return Decision(CRON, Observed, format!("Cron dispatched {command} as {user}."),
                "Dispatch does not establish the command outcome or which schedule entry triggered it.");
        }
    }
    if basis["source"] == "kernel_parent" {
        if let (Some(parent), Some(child)) = (
            field(basis, "parent_process_key"),
            field(basis, "process_key"),
        ) {
            if parent != child {
                return Decision(
                    CRON,
                    Observed,
                    format!(
                        "The host cron process had a live child at capture: {}.",
                        chain.dst_runtime_actor.as_deref().unwrap_or(child)
                    ),
                    "This snapshot does not identify the schedule entry or the command outcome.",
                );
            }
        }
    }
    Decision(
        CRON,
        InsufficientEvidence,
        "A possible cron association was recorded.".into(),
        "A same-boot dispatch record or a verified live cron child is missing.",
    )
}

fn cron_job(chain: &ChainView, basis: &Value) -> Option<Decision> {
    let path = basis["pod_to_controller"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if basis["controller_kind"] != "CronJob" && !path.iter().any(|v| v["kind"] == "CronJob") {
        return None;
    }
    if let [pod, job, schedule, ..] = path {
        let objects = [pod, job, schedule];
        let uids: BTreeSet<_> = objects.iter().filter_map(|v| field(v, "uid")).collect();
        if basis["source"] == "metadata.ownerReferences"
            && pod["kind"] == "Pod"
            && job["kind"] == "Job"
            && schedule["kind"] == "CronJob"
            && uids.len() == 3
            && field(pod, "uid") == chain.dst_pod_uid.as_deref()
            && pod["uid"] == basis["pod_uid"]
            && field(pod, "namespace").is_some()
            && objects
                .iter()
                .all(|v| v["namespace"] == pod["namespace"] && field(v, "name").is_some())
        {
            return Some(Decision(CRON_JOB, Observed,
                format!("CronJob {} owns Job {} controlling Pod {} in {}.", schedule["name"], job["name"], pod["name"], pod["namespace"]),
                "Ownership does not establish who scheduled the job or whether its command finished."));
        }
    }
    Some(Decision(
        CRON_JOB,
        InsufficientEvidence,
        "A CronJob reference was recovered.".into(),
        "The Pod, Job and CronJob do not form a verified ownership path for this Pod UID.",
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

impl AnalysisReader {
    pub fn attack_mappings(
        &self,
        filter: &QueryFilter,
        technique: Option<&str>,
    ) -> Result<Vec<AttackMapping>> {
        let selected = technique.map(str::to_ascii_uppercase);
        let kinds: &[&str] = match selected.as_deref() {
            None => &[
                "host_image_build_chain",
                "runtime_image_match",
                "host_cron_chain",
                "k8s_controller_chain",
            ],
            Some("T1612") => &["host_image_build_chain", "runtime_image_match"],
            Some("T1053.003") => &["host_cron_chain"],
            Some("T1053.007") => &["k8s_controller_chain"],
            Some(_) => {
                anyhow::bail!("Unsupported technique. Supported: T1612, T1053.003, T1053.007.")
            }
        };
        ensure!(self.caps.has_table("cross_layer_chains"), "This analysis database has no cross-layer evidence table; ATT&CK mapping is unavailable.");
        let run_id: String = self
            .conn
            .query_row("SELECT run_id FROM analysis_runs LIMIT 1", [], |r| r.get(0))
            .context("Cannot identify the analysis run for ATT&CK evidence")?;
        let mut stmt = self
            .conn
            .prepare("SELECT node_name, min(boot_id) FROM capture_nodes GROUP BY node_name
                      HAVING count(DISTINCT boot_id)=1 AND count(boot_id)=count(*) AND min(boot_id)<>''")?;
        let boots = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        let chains = self.chains_by_stored_kind(
            &QueryFilter {
                all: true,
                offset: 0,
                ..filter.clone()
            },
            kinds,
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
        let mut supported_images = BTreeSet::new();
        let mut results = Vec::new();
        for chain in &chains {
            let basis = chain.basis.as_ref().unwrap_or(&Value::Null);
            let node = chain
                .src_node
                .as_deref()
                .context("Missing source node for ATT&CK evidence")?;
            let boot = boots.get(node).map(String::as_str);
            let mut evidence_ids = vec![chain.chain_id.clone()];
            let decision = match chain.chain_kind.as_str() {
                "host_image_build_chain" | "legacy_image_artifact_link" => {
                    let Decision(technique, status, mut behavior, limit) = image_build(basis, boot);
                    if status == Observed {
                        if let Some(key) = image_key(chain, &basis["runtime_image"]) {
                            let linked = match key.3 {
                                "manifest" => field(&basis["runtime_image"], "drift_id").is_some(),
                                _ => basis["local_build_event"]["config_digest"] == key.2,
                            };
                            if linked {
                                behavior.push_str(&format!(
                                    " Pod {} used the image.",
                                    chain.dst_pod_name.as_deref().unwrap_or(key.1)
                                ));
                                if let Some(ids) = image_matches.get(&key) {
                                    evidence_ids.extend_from_slice(ids);
                                    supported_images.extend(ids.iter().cloned());
                                }
                            }
                        }
                    }
                    Decision(technique, status, behavior, limit)
                }
                "runtime_image_match" => Decision(
                    IMAGE,
                    InsufficientEvidence,
                    format!(
                        "A runtime image reference matched an OCI document ({}).",
                        basis["digest"]
                    ),
                    "This match does not establish a build on this node.",
                ),
                "host_cron_chain" | "legacy_schedule_candidate" => cron(chain, basis, boot),
                "k8s_controller_chain" => match cron_job(chain, basis) {
                    Some(d) => d,
                    None => continue,
                },
                _ => continue,
            };
            let Decision(technique, status, behavior, limitation) = decision;
            results.push(AttackMapping {
                technique,
                status,
                behavior,
                limitation,
                run_id: run_id.clone(),
                node: node.into(),
                boot_id: boot.map(str::to_owned),
                pod_uid: chain.dst_pod_uid.clone(),
                evidence_ids,
                basis: if filter.detail {
                    chain.basis.clone()
                } else {
                    None
                },
            });
        }
        results.retain(|r| !supported_images.contains(&r.evidence_ids[0]));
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
