//! Memory observations: a token-bearing request is not an execution history.
use crate::{
    reader::{AnalysisReader, QueryFilter},
    writer::WriteParams,
};
use anyhow::Result;
use rrudrok_core::{api_usage::*, control_socket::CaptureScope, elf_core::ElfCore};
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::credentials::{hash_id, CredentialRegistry};
pub use crate::credentials::{ApiLocation, ApiTokenRecord};
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiRequestRecord {
    pub id: String,
    pub scope: CaptureScope,
    pub holder: ApiLocation,
    pub token_id: String,
    pub artifact: RequestArtifact,
    pub api: Option<ApiTarget>,
    pub server_identity: String,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApiUsageView {
    pub feature_status: String,
    pub reasons: Vec<String>,
    pub tokens: Vec<ApiTokenRecord>,
    pub requests: Vec<ApiRequestRecord>,
    pub total_requests: usize,
    pub total_tokens: usize,
}
struct Builder<'a> {
    credentials: &'a mut CredentialRegistry,
    requests: BTreeMap<String, ApiRequestRecord>,
}
impl Builder<'_> {
    fn request(&mut self, mut artifact: RequestArtifact, mut holder: ApiLocation) {
        let Some(raw) = bearer_token(&artifact).map(str::to_string) else {
            return;
        };
        let Some(claims) = decode_token(&raw) else {
            return;
        };
        if claims.service_account.is_none() || claims.namespace.is_none() {
            return;
        }
        let token_id = format!("api:token:{}", fingerprint(&raw));
        // All token-bearing requests are retained. API-looking paths only produce candidates.
        artifact.url = artifact.url.replace(&raw, "<redacted>");
        let api = classify_target(&artifact.method, &artifact.url);
        let id = hash_id(
            "api:request",
            (
                &holder.scope,
                &holder.process_key,
                &artifact.source,
                artifact.request_address,
                &artifact.method,
                &artifact.url,
                &token_id,
            ),
        );
        holder.source = artifact.source.clone();
        holder.evidence = artifact.evidence.clone();
        holder.request_ids = vec![id.clone()];
        self.credentials.token(&raw, holder.clone());
        for (name, values) in &mut artifact.headers {
            if name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization")
            {
                *values = vec!["Bearer <redacted>".into()];
            }
        }
        // Bodies and nonessential headers can contain other credentials: only retain safe metadata.
        artifact.headers.retain(|k, _| {
            [
                "authorization",
                "host",
                "user-agent",
                "content-type",
                "impersonate-user",
                "impersonate-group",
            ]
            .iter()
            .any(|s| k.eq_ignore_ascii_case(s))
        });
        if let Some(r) = &mut artifact.response {
            r.headers.retain(|k, _| {
                ["content-type", "audit-id"]
                    .iter()
                    .any(|s| k.eq_ignore_ascii_case(s))
            });
        }
        let mut encoded = serde_json::to_value(&artifact).expect("serializable artifact");
        redact_token_strings(&mut encoded, &raw);
        artifact = serde_json::from_value(encoded).expect("same artifact schema");
        self.requests.entry(id.clone()).or_insert(ApiRequestRecord {
            id,
            scope: holder.scope.clone(),
            holder,
            token_id,
            server_identity: if api.is_some() {
                "candidate"
            } else {
                "unclassified"
            }
            .into(),
            artifact,
            api,
        });
    }
}
fn redact_token_strings(value: &mut Value, raw: &str) {
    match value {
        Value::String(s) => *s = s.replace(raw, "<redacted>"),
        Value::Array(a) => {
            for v in a {
                redact_token_strings(v, raw);
            }
        }
        Value::Object(o) => {
            for v in o.values_mut() {
                redact_token_strings(v, raw);
            }
        }
        _ => {}
    }
}
fn prefix_location(location: &mut ApiLocation, slug: &str) {
    if !location.process_key.is_empty() {
        location.process_key = format!("{slug}:{}", location.process_key);
    }
    if let Some(id) = &mut location.target_id {
        *id = format!("{slug}:{id}");
    }
    prefix_evidence(&mut location.evidence, slug);
}
fn prefix_evidence(evidence: &mut [ApiEvidence], slug: &str) {
    for e in evidence.iter_mut().filter(|e| !e.input_id.is_empty()) {
        e.input_id = format!("{slug}:{}", e.input_id);
    }
}
pub(crate) fn write_record(
    tx: &Transaction<'_>,
    key: &str,
    kind: &str,
    scope: &CaptureScope,
    value: impl Serialize,
) -> Result<()> {
    tx.execute(
        "INSERT INTO api_usage_records VALUES (?1,?2,?3,?4,?5,?6)",
        params![
            key,
            kind,
            scope.node_name,
            scope.capture_id,
            scope.boot_id,
            serde_json::to_string(&value)?
        ],
    )?;
    Ok(())
}
/// Reads full captured ELF bytes, never session preview text. Work is capped per core.
pub(crate) fn recover_requests(
    tx: &Transaction<'_>,
    p: &WriteParams<'_>,
    scope: &CaptureScope,
    capture_time: Option<i64>,
    credentials: &mut CredentialRegistry,
) -> Result<(Vec<ApiRequestRecord>, Vec<String>)> {
    let mut b = Builder {
        credentials,
        requests: BTreeMap::new(),
    };
    let mut reasons = Vec::new();
    for rt in p.runtime_results {
        let Some(target) = p.pod_targets.iter().find(|t| t.target_id == rt.target_id) else {
            continue;
        };
        let holder = crate::credentials::runtime_location(tx, rt, target, scope, capture_time);
        for record in rt.records.iter().filter(|r| r.kind == "go_api_request") {
            match serde_json::from_value::<RequestArtifact>(record.payload.clone()) {
                Ok(a) => b.request(a, holder.clone()),
                Err(_) => reasons.push("typed_request_record_invalid".into()),
            }
        }
        // Generic HTTP recovery is independent of runtime version support.
        match ElfCore::open_with_mappings(&target.core_path, &target.manifest_mappings) {
            Ok(core) => {
                let mut budget = 64usize << 20;
                let mut count = 0;
                for seg in core
                    .segments
                    .iter()
                    .filter(|s| s.p_flags & 2 != 0 && s.p_flags & 4 != 0)
                {
                    if budget == 0 || count >= 1024 {
                        reasons.push("raw_scan_budget_exceeded".into());
                        break;
                    }
                    let start = seg.p_offset as usize;
                    let length = (seg.p_filesz as usize).min(budget);
                    let Some(bytes) = start
                        .checked_add(length)
                        .and_then(|e| core.map.get(start..e))
                    else {
                        continue;
                    };
                    budget -= length;
                    // Parser cap is 16MiB; overlap one maximum header block across chunks.
                    let step = (16usize << 20) - (64 << 10);
                    for offset in (0..bytes.len()).step_by(step) {
                        let chunk = &bytes[offset..bytes.len().min(offset + (16 << 20))];
                        let base = seg.p_vaddr + offset as u64;
                        let artifacts = if chunk.windows(4).any(|w| w == b"HTTP") {
                            parse_http1_requests(chunk, base)
                        } else {
                            vec![]
                        };
                        for mut a in artifacts
                            .into_iter()
                            .chain(parse_http2_requests(chunk, base))
                        {
                            if count >= 1024 {
                                reasons.push("raw_request_budget_exceeded".into());
                                break;
                            }
                            for e in &mut a.evidence {
                                e.input_id = format!("core:{}", rt.target_id);
                            }
                            b.request(a, holder.clone());
                            count += 1;
                        }
                        if count >= 1024 {
                            break;
                        }
                    }
                }
            }
            Err(_) => reasons.push("core_not_readable".into()),
        }
    }
    Ok((b.requests.into_values().collect(), reasons))
}
fn matches_holder(
    l: &ApiLocation,
    f: &QueryFilter,
    target: Option<&crate::target_filter::TargetFilter>,
) -> bool {
    f.node.as_ref().is_none_or(|n| *n == l.scope.node_name)
        && f.pid.is_none_or(|p| p == l.host_pid)
        && target.is_none_or(|t| t.matches_scope_target(&l.scope, l.target_id.as_deref()))
        && f.pod.as_ref().is_none_or(|p| {
            l.pod_uid.as_ref() == Some(p)
                || l.pod_name.as_ref() == Some(p)
                || l.namespace.as_ref() == Some(p)
                || l.namespace
                    .as_ref()
                    .zip(l.pod_name.as_ref())
                    .is_some_and(|(ns, n)| format!("{ns}/{n}") == *p)
        })
}
impl AnalysisReader {
    pub fn api_usage(
        &self,
        filter: &QueryFilter,
        service_account: Option<&str>,
        token: Option<&str>,
    ) -> Result<ApiUsageView> {
        let target = self.resolve_target_filter(filter)?;
        if !self.caps.has_table("api_usage_records") {
            return Ok(ApiUsageView {
                feature_status: "unavailable".into(),
                reasons: vec!["api_usage_not_preserved".into()],
                ..Default::default()
            });
        }
        let mut stmt = self
            .conn
            .prepare("SELECT kind,payload FROM api_usage_records ORDER BY id")?;
        let mut rows = stmt.query([])?;
        let mut tokens = BTreeMap::<String, ApiTokenRecord>::new();
        let mut requests = Vec::new();
        let mut statuses = Vec::new();
        let mut reasons = vec![];
        while let Some(r) = rows.next()? {
            let kind: String = r.get(0)?;
            let payload: String = r.get(1)?;
            match kind.as_str() {
                "scope" => {
                    let v: Value = serde_json::from_str(&payload)?;
                    if filter
                        .node
                        .as_deref()
                        .is_none_or(|nf| v["scope"]["node_name"].as_str() == Some(nf))
                    {
                        statuses.push(v["status"].as_str().unwrap_or("partial").to_string());
                        if let Some(a) = v["reasons"].as_array() {
                            reasons.extend(a.iter().filter_map(|s| s.as_str().map(str::to_string)));
                        }
                    }
                }
                "token" => {
                    let t: ApiTokenRecord = serde_json::from_str(&payload)?;
                    if token.is_some_and(|id| id != t.id)
                        || service_account.is_some_and(|sa| {
                            format!(
                                "{}/{}",
                                t.claims.namespace.as_deref().unwrap_or(""),
                                t.claims.service_account.as_deref().unwrap_or("")
                            ) != sa
                        })
                    {
                        continue;
                    }
                    if let Some(old) = tokens.get_mut(&t.id) {
                        old.locations.extend(t.locations);
                        old.findings.extend(t.findings);
                        old.also_observed_in.extend(t.also_observed_in);
                    } else {
                        tokens.insert(t.id.clone(), t);
                    }
                }
                "request" => {
                    let r: ApiRequestRecord = serde_json::from_str(&payload)?;
                    if matches_holder(&r.holder, filter, target.as_ref()) {
                        requests.push(r);
                    }
                }
                _ => {}
            }
        }
        tokens.retain(|_, t| {
            let extra_obs = t
                .locations
                .iter()
                .filter(|l| !matches_holder(l, filter, target.as_ref()))
                .filter_map(|l| {
                    l.namespace
                        .as_ref()
                        .zip(l.pod_name.as_ref())
                        .map(|(n, p)| format!("{n}/{p}"))
                })
                .collect::<Vec<_>>();
            t.also_observed_in.extend(extra_obs);
            t.locations
                .retain(|l| matches_holder(l, filter, target.as_ref()));
            !t.locations.is_empty()
        });
        requests.retain(|r| tokens.contains_key(&r.token_id));
        for t in tokens.values_mut() {
            t.locations.sort_by(|a, b| a.id.cmp(&b.id));
            t.locations.dedup_by(|a, b| a.id == b.id);
            t.request_ids = requests
                .iter()
                .filter(|r| r.token_id == t.id)
                .map(|r| r.id.clone())
                .collect();
            let ids: BTreeSet<_> = t.request_ids.iter().collect();
            for l in &mut t.locations {
                l.request_ids.retain(|id| ids.contains(id));
            }
            if t.locations
                .iter()
                .filter_map(|l| l.pod_uid.as_ref())
                .collect::<BTreeSet<_>>()
                .len()
                > 1
            {
                t.findings.push("same_token_in_multiple_pods".into());
            }
            t.findings = t
                .locations
                .iter()
                .flat_map(|l| l.findings.clone())
                .chain(
                    t.findings
                        .iter()
                        .filter(|f| f.as_str() == "same_token_in_multiple_pods")
                        .cloned(),
                )
                .collect();
            t.findings.sort();
            t.findings.dedup();
            t.also_observed_in.sort();
            t.also_observed_in.dedup();
        }
        let total_requests = requests.len();
        let total_tokens = tokens.len();
        let feature_status = if statuses.is_empty() {
            "available"
        } else if statuses.iter().all(|s| s == "unavailable") {
            "unavailable"
        } else if statuses.iter().all(|s| s == "available") {
            "available"
        } else {
            "partial"
        };
        let feature_status = if total_tokens == 0 && feature_status == "available" {
            reasons.push("no_matching_token_observation".into());
            "partial"
        } else {
            feature_status
        };
        Ok(ApiUsageView {
            feature_status: feature_status.into(),
            reasons,
            tokens: tokens
                .into_values()
                .skip(filter.offset)
                .take(filter.effective_limit())
                .collect(),
            requests: requests
                .into_iter()
                .skip(filter.offset)
                .take(filter.effective_limit())
                .collect(),
            total_requests,
            total_tokens,
        })
    }
    pub fn inspect_api_usage(&self, id: &str) -> Result<Value> {
        if id.starts_with("api:token:") {
            let view = self.api_usage(
                &QueryFilter {
                    all: true,
                    ..Default::default()
                },
                None,
                Some(id),
            )?;
            if let Some(t) = view.tokens.first() {
                return Ok(serde_json::to_value(t)?);
            }
        } else if self.caps.has_table("api_usage_records") {
            let value: Option<String> = self
                .conn
                .query_row(
                    "SELECT payload FROM api_usage_records WHERE id=?1 AND kind='request'",
                    [id],
                    |r| r.get(0),
                )
                .ok();
            if let Some(v) = value {
                return Ok(serde_json::from_str(&v)?);
            }
        }
        anyhow::bail!("No API usage record matching '{id}'")
    }
}
pub(crate) fn merge_api_usage(tx: &Transaction<'_>, source: &Connection, slug: &str) -> Result<()> {
    let exists: bool = source.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='api_usage_records')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(());
    }
    let mut s = source
        .prepare("SELECT id,kind,node_name,capture_id,boot_id,payload FROM api_usage_records")?;
    let mut rows = s.query([])?;
    while let Some(r) = rows.next()? {
        let kind: String = r.get(1)?;
        let mut payload: String = r.get(5)?;
        if kind == "token" {
            let mut token: ApiTokenRecord = serde_json::from_str(&payload)?;
            for l in &mut token.locations {
                prefix_location(l, slug);
            }
            payload = serde_json::to_string(&token)?;
        } else if kind == "request" {
            let mut request: ApiRequestRecord = serde_json::from_str(&payload)?;
            prefix_location(&mut request.holder, slug);
            prefix_evidence(&mut request.artifact.evidence, slug);
            if let Some(response) = &mut request.artifact.response {
                prefix_evidence(&mut response.evidence, slug);
            }
            payload = serde_json::to_string(&request)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO api_usage_records VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                payload
            ],
        )?;
    }
    Ok(())
}

/// Propagate cluster-wide cross-pod findings onto stored `api_usage_records` token rows during `analyze`.
pub(crate) fn finalize_cluster_api_usage(tx: &Transaction<'_>) -> Result<()> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='api_usage_records')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(());
    }
    let mut rows_by_token_id: BTreeMap<
        String,
        Vec<(String, String, String, String, String, ApiTokenRecord)>,
    > = BTreeMap::new();
    {
        let mut s = tx.prepare(
            "SELECT id,kind,node_name,capture_id,boot_id,payload FROM api_usage_records WHERE kind='token'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let kind: String = r.get(1)?;
            let node_name: String = r.get(2)?;
            let capture_id: String = r.get(3)?;
            let boot_id: String = r.get(4)?;
            let payload: String = r.get(5)?;
            let tok: ApiTokenRecord = serde_json::from_str(&payload)?;
            rows_by_token_id
                .entry(tok.id.clone())
                .or_default()
                .push((id, kind, node_name, capture_id, boot_id, tok));
        }
    }
    for (_tok_id, items) in rows_by_token_id {
        let distinct_pods: BTreeSet<String> = items
            .iter()
            .flat_map(|(_, _, _, _, _, t)| t.locations.iter())
            .filter_map(|l| l.pod_uid.clone())
            .collect();
        if distinct_pods.len() <= 1 {
            continue;
        }
        for (id, kind, node_name, capture_id, boot_id, mut tok) in items {
            if !tok
                .findings
                .iter()
                .any(|f| f == "same_token_in_multiple_pods")
            {
                tok.findings.push("same_token_in_multiple_pods".into());
                tok.findings.sort();
                tok.findings.dedup();
                let payload = serde_json::to_string(&tok)?;
                tx.execute(
                    "INSERT OR REPLACE INTO api_usage_records VALUES(?1,?2,?3,?4,?5,?6)",
                    params![id, kind, node_name, capture_id, boot_id, payload],
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_request_header_masks_long_token_and_retains_explicit_response_only() {
        // A second token with the same claims stays separate by exact byte hash.
        let raw="eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6cHJvZDpyZWFkZXIiLCJrdWJlcm5ldGVzLmlvIjp7Im5hbWVzcGFjZSI6InByb2QiLCJzZXJ2aWNlYWNjb3VudCI6eyJuYW1lIjoicmVhZGVyIn0sInBvZCI6eyJ1aWQiOiJ1aWQtd2ViIn19fQ.c2lnbmF0dXJl";
        let holder = ApiLocation {
            pod_uid: Some("uid-other".into()),
            scope: CaptureScope {
                capture_id: "c".into(),
                node_name: "n".into(),
                boot_id: "b".into(),
            },
            ..Default::default()
        };
        let mut credentials = CredentialRegistry::default();
        let mut b = Builder {
            credentials: &mut credentials,
            requests: BTreeMap::new(),
        };
        let a = RequestArtifact {
            request_address: Some(100),
            method: "GET".into(),
            url: "https://kubernetes.default.svc/api/v1/namespaces/prod/pods".into(),
            headers: BTreeMap::from([
                ("Authorization".into(), vec![format!("Bearer {raw}")]),
                ("User-Agent".into(), vec![raw.into()]),
            ]),
            source: "go_typed_request".into(),
            ..Default::default()
        };
        assert!(!b
            .credentials
            .candidate(&(raw.to_string() + "QUFBQUFBQUFB"), holder.clone()));
        b.request(a.clone(), holder.clone());
        b.request(a, holder.clone());
        assert!(!b
            .credentials
            .candidate(&(raw.to_string() + "QUFBQUFBQUFB"), holder.clone()));
        b.credentials
            .token(&raw.replace("c2lnbmF0dXJl", "b3RoZXJzaWduYXR1cmU"), holder);
        let requests: Vec<_> = b.requests.into_values().collect();
        credentials.refresh();
        let tokens: Vec<_> = credentials.tokens.into_values().collect();
        assert_eq!(tokens.len(), 2);
        assert_eq!(requests.len(), 1);
        assert!(requests[0].artifact.response.is_none());
        assert!(!serde_json::to_string(&requests).unwrap().contains(raw));
        assert_eq!(
            tokens
                .iter()
                .find(|t| t.id == requests[0].token_id)
                .unwrap()
                .locations
                .len(),
            1
        );
        assert_eq!(
            requests[0].artifact.headers["Authorization"],
            vec!["Bearer <redacted>"]
        );
        assert!(tokens
            .iter()
            .all(|t| t.findings.contains(&"bound_pod_uid_mismatch".into())));
    }
    #[test]
    fn cluster_merge_rewrites_memory_input_and_process_references() {
        let mut source = Connection::open_in_memory().unwrap();
        source.execute_batch(crate::writer::SCHEMA_V7).unwrap();
        let request = ApiRequestRecord {
            id: "api:request:test".into(),
            holder: ApiLocation {
                process_key: "100:1".into(),
                target_id: Some("target".into()),
                evidence: vec![ApiEvidence {
                    input_id: "core:target".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            artifact: RequestArtifact {
                evidence: vec![ApiEvidence {
                    input_id: "core:target".into(),
                    ..Default::default()
                }],
                response: Some(ResponseArtifact {
                    evidence: vec![ApiEvidence {
                        input_id: "core:target".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let tx = source.transaction().unwrap();
        write_record(
            &tx,
            &request.id,
            "request",
            &CaptureScope::default(),
            &request,
        )
        .unwrap();
        tx.commit().unwrap();
        let mut dest = Connection::open_in_memory().unwrap();
        dest.execute_batch(crate::writer::SCHEMA_V7).unwrap();
        let tx = dest.transaction().unwrap();
        merge_api_usage(&tx, &source, "node-a").unwrap();
        tx.commit().unwrap();
        let p: String = dest
            .query_row("SELECT payload FROM api_usage_records", [], |r| r.get(0))
            .unwrap();
        let got: ApiRequestRecord = serde_json::from_str(&p).unwrap();
        assert_eq!(got.artifact.evidence[0].input_id, "node-a:core:target");
        assert_eq!(
            got.artifact.response.unwrap().evidence[0].input_id,
            "node-a:core:target"
        );
        assert_eq!(got.holder.evidence[0].input_id, "node-a:core:target");
        assert_eq!(got.holder.process_key, "node-a:100:1");
        assert_eq!(got.holder.target_id.as_deref(), Some("node-a:target"));
    }
}
