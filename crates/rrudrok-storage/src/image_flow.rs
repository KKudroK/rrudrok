//! Evidence-bounded image-to-HTTP flow candidates from one analysis database.
use crate::reader::{AnalysisReader, QueryFilter, SessionBufferView};
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FlowSession {
    pub session_id: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub host_pid: Option<i64>,
    pub address_or_offset: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImageIdentity {
    pub digest: String,
    pub artifact_id: String,
    pub source_kind: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ImageFlowView {
    pub node_name: String,
    pub event_marker: String,
    pub workload: FlowSession,
    pub image_identity: Option<ImageIdentity>,
    pub workload_post: Option<FlowSession>,
    pub receiver_post: FlowSession,
    pub registry_manifest_candidates: Vec<ImageIdentity>,
    pub relation: String,
    pub limits: Vec<String>,
}

fn event_marker(text: &str) -> Option<String> {
    // Only complete event fields can correlate two independently recovered buffers.
    text.match_indices("event=").find_map(|(start, prefix)| {
        if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric()
            || start > 0 && text.as_bytes()[start - 1] == b'_'
        {
            return None;
        }
        let marker = text[start + prefix.len()..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .next()?;
        (8..=128).contains(&marker.len()).then(|| marker.to_owned())
    })
}

fn digest(text: &str) -> Option<String> {
    for (start, _) in text.match_indices("sha256:") {
        let candidate = text.get(start..start + 71)?;
        if candidate[7..].bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(candidate.to_ascii_lowercase());
        }
    }
    None
}

fn evidence(s: &SessionBufferView) -> FlowSession {
    FlowSession {
        session_id: s.session_id.clone(),
        pod_uid: s.pod_uid.clone(),
        pod_name: s.pod_name.clone(),
        host_pid: s.host_pid,
        address_or_offset: s.address_or_offset.clone(),
        method: s.method_or_status.clone(),
        path: s.path_or_uri.clone(),
    }
}

fn same_capture(a: &SessionBufferView, b: &SessionBufferView) -> bool {
    a.node_name == b.node_name && a.pod_uid.is_some() && b.pod_uid.is_some()
}

fn is_post(s: &SessionBufferView) -> bool {
    s.method_or_status.as_deref() == Some("POST") && s.direction.as_deref() == Some("request")
}

fn derive(
    sessions: &[SessionBufferView],
    images: &BTreeMap<(String, String), Vec<ImageIdentity>>,
    registry: &BTreeMap<String, Vec<ImageIdentity>>,
    filter: &QueryFilter,
) -> Vec<ImageFlowView> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for receiver in sessions.iter().filter(|s| is_post(s)) {
        let Some(marker) = receiver.preview_utf8.as_deref().and_then(event_marker) else {
            continue;
        };
        for workload in sessions.iter().filter(|s| {
            same_capture(s, receiver)
                && s.pod_uid != receiver.pod_uid
                && s.preview_utf8.as_deref().and_then(event_marker).as_deref() == Some(&marker)
        }) {
            if filter.pod.as_deref().is_some_and(|p| {
                workload.pod_uid.as_deref() != Some(p)
                    && !workload.pod_name.as_deref().is_some_and(|n| n.contains(p))
            }) {
                continue;
            }
            let uid = workload.pod_uid.as_deref().unwrap_or_default();
            let key = (
                workload.node_name.clone(),
                uid.to_owned(),
                receiver.session_id.clone(),
                marker.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            let mut related: Vec<&SessionBufferView> = sessions
                .iter()
                .filter(|s| {
                    s.node_name == workload.node_name
                        && s.pod_uid == workload.pod_uid
                        && s.preview_utf8.as_deref().and_then(event_marker).as_deref()
                            == Some(&marker)
                })
                .collect();
            related.sort_by_key(|s| (!is_post(s), s.session_id.clone()));
            let sender = related
                .iter()
                .copied()
                .find(|s| is_post(s) && s.path_or_uri == receiver.path_or_uri);
            let reference = related
                .iter()
                .copied()
                .find(|s| !is_post(s))
                .unwrap_or(workload);
            let identities = images.get(&(workload.node_name.clone(), uid.to_owned()));
            let image = identities.and_then(|xs| (xs.len() == 1).then(|| xs[0].clone()));
            let mut limits = Vec::new();
            if image.is_none() {
                limits.push(
                    if identities.is_some_and(|xs| xs.len() > 1) {
                        "multiple_runtime_image_ids_without_container_binding"
                    } else {
                        "workload_image_id_not_recovered"
                    }
                    .to_string(),
                );
            }
            if sender.is_none() {
                limits.push("workload_post_buffer_not_recovered".into());
            }
            if sender.is_some_and(|s| s.peer_pod_uid != receiver.pod_uid) {
                limits.push("sender_socket_to_receiver_not_verified".into());
            }
            limits.push("image_push_and_tag_replacement_order_not_verified".into());
            limits.push("post_buffer_direction_and_delivery_not_proven".into());
            let relation = if image.is_some() && sender.is_some() {
                "image_and_workload_post_memory_correlation"
            } else {
                "partial_memory_correlation"
            }
            .to_string();
            out.push(ImageFlowView {
                node_name: workload.node_name.clone(),
                event_marker: marker.clone(),
                workload: evidence(reference),
                image_identity: image,
                workload_post: sender.map(evidence),
                receiver_post: evidence(receiver),
                registry_manifest_candidates: registry
                    .get(&workload.node_name)
                    .cloned()
                    .unwrap_or_default(),
                relation,
                limits,
            });
        }
    }
    out.sort_by(|a, b| {
        (&a.node_name, &a.event_marker, &a.workload.pod_name).cmp(&(
            &b.node_name,
            &b.event_marker,
            &b.workload.pod_name,
        ))
    });
    out.into_iter()
        .skip(filter.offset)
        .take(filter.effective_limit())
        .collect()
}

impl AnalysisReader {
    pub fn image_flows(&self, filter: &QueryFilter) -> Result<Vec<ImageFlowView>> {
        let mut stmt=self.conn.prepare("SELECT record_json FROM workload_image_flows WHERE (?1 IS NULL OR instr(lower(node_name),lower(?1))>0) AND (?2 IS NULL OR pod_uid=?2 OR instr(pod_name,?2)>0) ORDER BY flow_index LIMIT ?3 OFFSET ?4")?;
        let mut rows = stmt.query(params![
            filter.node,
            filter.pod,
            i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX),
            filter.offset
        ])?;
        let mut result = Vec::new();
        while let Some(r) = rows.next()? {
            result.push(serde_json::from_str(r.get_ref(0)?.as_str()?)?);
        }
        Ok(result)
    }
    pub(crate) fn derive_image_flows(&self, filter: &QueryFilter) -> Result<Vec<ImageFlowView>> {
        if !self.caps.has_table("session_buffers") {
            return Ok(Vec::new());
        }
        let query = QueryFilter {
            all: true,
            node: filter.node.clone(),
            ..Default::default()
        };
        let mut sessions = self.sessions(&query)?;
        sessions.extend(self.requests(&query)?);
        let mut images = BTreeMap::<(String, String), Vec<ImageIdentity>>::new();
        if self.caps.has_table("carved_artifacts") && self.caps.has_table("processes") {
            let mut observed = HashSet::new();
            let mut processes = self.conn.prepare("SELECT node_name,pod_uid,container_id FROM processes WHERE pod_uid IS NOT NULL AND container_id IS NOT NULL")?;
            let mut process_rows = processes.query(params![])?;
            while let Some(row) = process_rows.next()? {
                observed.insert((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ));
            }
            let mut stmt = self.conn.prepare("SELECT CAST(id AS TEXT),node_name,detail_json FROM carved_artifacts WHERE kind IN ('k8s_pod_json','cached_pod_status')")?;
            let mut rows = stmt.query(params![])?;
            while let Some(row) = rows.next()? {
                let (id, node, detail): (String, String, Option<String>) =
                    (row.get(0)?, row.get(1)?, row.get(2)?);
                let Some(raw) = detail
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .and_then(|v| v.get("raw_json").and_then(Value::as_str).map(str::to_owned))
                else {
                    continue;
                };
                let Ok(pod) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                let Some(uid) = pod.pointer("/metadata/uid").and_then(Value::as_str) else {
                    continue;
                };
                for status in pod
                    .pointer("/status/containerStatuses")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let Some(container_id) = status
                        .get("containerID")
                        .and_then(Value::as_str)
                        .and_then(|id| id.split_once("://").map(|(_, id)| id))
                    else {
                        continue;
                    };
                    if !observed.contains(&(node.clone(), uid.to_owned(), container_id.to_owned()))
                    {
                        continue;
                    }
                    let Some(image_id) = status.get("imageID").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(hash) = digest(image_id) else {
                        continue;
                    };
                    let entry = images.entry((node.clone(), uid.to_owned())).or_default();
                    if !entry.iter().any(|x| x.digest == hash) {
                        entry.push(ImageIdentity {
                            digest: hash,
                            artifact_id: id.clone(),
                            source_kind: "pod_status_imageID".into(),
                        });
                    }
                }
            }
        }
        let mut registry = BTreeMap::<String, Vec<ImageIdentity>>::new();
        for s in &sessions {
            let Some(preview) = s.preview_utf8.as_deref() else {
                continue;
            };
            if s.direction.as_deref() != Some("response")
                || !preview.contains("Docker-Content-Digest:")
                || !preview.contains("manifest")
            {
                continue;
            }
            let Some(hash) = preview
                .split("Docker-Content-Digest:")
                .nth(1)
                .and_then(digest)
            else {
                continue;
            };
            let entry = registry.entry(s.node_name.clone()).or_default();
            if !entry.iter().any(|x| x.digest == hash) {
                entry.push(ImageIdentity {
                    digest: hash,
                    artifact_id: s.session_id.clone(),
                    source_kind: "registry_manifest_response_unbound".into(),
                });
            }
        }
        Ok(derive(&sessions, &images, &registry, filter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_exact_marker_and_digest_only() {
        assert_eq!(
            event_marker("event=case-123456 receiver_ack=true").as_deref(),
            Some("case-123456")
        );
        assert_eq!(event_marker("event=short"), None);
        assert_eq!(event_marker("other_event=case-123456"), None);
        assert_eq!(event_marker(&format!("event={}", "a".repeat(129))), None);
        assert_eq!(
            digest(&format!("image@sha256:{}", "a".repeat(64))),
            Some(format!("sha256:{}", "a".repeat(64)))
        );
        assert_eq!(digest("sha256:1234"), None);
    }

    fn session(
        id: &str,
        node: &str,
        pod: &str,
        method: Option<&str>,
        body: &str,
    ) -> SessionBufferView {
        SessionBufferView {
            session_id: id.into(),
            node_name: node.into(),
            pod_uid: Some(pod.into()),
            pod_name: Some(pod.into()),
            pod_namespace: Some("lab".into()),
            process_key: None,
            target_id: None,
            host_pid: Some(7),
            comm: None,
            protocol: "http".into(),
            direction: Some(
                if method.is_some() {
                    "request"
                } else {
                    "buffer"
                }
                .into(),
            ),
            source_kind: "core_rw_buffer".into(),
            fd: None,
            sock_address: None,
            local_endpoint: None,
            remote_endpoint: None,
            peer_node: None,
            peer_pod_uid: None,
            peer_pod_name: None,
            method_or_status: method.map(str::to_owned),
            path_or_uri: method.map(|_| "/ingest".into()),
            host_header: None,
            correlation_ids: Vec::new(),
            byte_length: body.len() as i64,
            address_or_offset: None,
            preview_utf8: Some(body.into()),
            preview_hex: None,
            basis: None,
        }
    }

    #[test]
    fn does_not_upgrade_receiver_only_post_to_sender_attribution() {
        let rows = vec![
            session(
                "work",
                "node-a",
                "api",
                None,
                "IMPLANT_EXECUTED event=case-123456",
            ),
            session(
                "recv",
                "node-a",
                "receiver",
                Some("POST"),
                "event=case-123456",
            ),
        ];
        let result = derive(
            &rows,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &QueryFilter::default(),
        );
        assert_eq!(result.len(), 1);
        assert!(result[0].workload_post.is_none());
        assert!(result[0].image_identity.is_none());
        assert_eq!(result[0].relation, "partial_memory_correlation");
        assert!(result[0]
            .limits
            .contains(&"workload_post_buffer_not_recovered".into()));
    }

    #[test]
    fn requires_same_node_and_exact_event_and_image_id() {
        let rows = vec![
            session("work", "node-a", "api", None, "event=case-123456"),
            session("send", "node-a", "api", Some("POST"), "event=case-123456"),
            session(
                "wrong",
                "node-b",
                "receiver",
                Some("POST"),
                "event=case-123456",
            ),
            session(
                "other",
                "node-a",
                "receiver",
                Some("POST"),
                "event=case-999999",
            ),
            session(
                "recv",
                "node-a",
                "receiver",
                Some("POST"),
                "event=case-123456",
            ),
        ];
        let mut images = BTreeMap::new();
        images.insert(
            ("node-a".into(), "api".into()),
            vec![ImageIdentity {
                digest: format!("sha256:{}", "a".repeat(64)),
                artifact_id: "pod-status-1".into(),
                source_kind: "pod_status_imageID".into(),
            }],
        );
        let result = derive(
            &rows,
            &images,
            &BTreeMap::new(),
            &QueryFilter {
                pod: Some("api".into()),
                ..Default::default()
            },
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].workload_post.as_ref().unwrap().session_id, "send");
        assert_eq!(
            result[0].relation,
            "image_and_workload_post_memory_correlation"
        );
        assert!(result[0]
            .limits
            .contains(&"sender_socket_to_receiver_not_verified".into()));
    }
}
