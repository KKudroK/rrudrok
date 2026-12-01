//! Shared ServiceAccount identity, discovery locations and holder findings.
//! API usage contributes Authorization observations; it does not own another token inventory.
use crate::{
    api_usage::{self},
    writer::WriteParams,
};
use anyhow::Result;
use rrudrok_core::{api_usage::*, control_socket::CaptureScope};
#[cfg(test)]
use rusqlite::Connection;
use rusqlite::{params, Transaction};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiLocation {
    pub id: String,
    pub scope: CaptureScope,
    pub host_pid: i64,
    pub process_key: String,
    pub target_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub namespace: Option<String>,
    pub container_id: Option<String>,
    pub comm: String,
    pub source: String,
    pub address_or_path: Option<String>,
    pub capture_time: Option<i64>,
    pub claim_time_state: String,
    pub evidence: Vec<ApiEvidence>,
    pub request_ids: Vec<String>,
    pub findings: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiTokenRecord {
    pub id: String,
    pub fingerprint: String,
    pub claims: TokenClaims,
    pub signature: String,
    pub locations: Vec<ApiLocation>,
    pub request_ids: Vec<String>,
    pub findings: Vec<String>,
    pub also_observed_in: Vec<String>,
}
#[derive(Default)]
pub(crate) struct CredentialRegistry {
    pub(crate) tokens: BTreeMap<String, ApiTokenRecord>,
    raw_values: BTreeMap<String, String>,
}
pub(crate) fn hash_id(prefix: &str, value: impl Serialize) -> String {
    format!(
        "{prefix}:{}",
        fingerprint(&serde_json::to_string(&value).expect("serializable identity"))
    )
}
impl CredentialRegistry {
    pub(crate) fn token(&mut self, raw: &str, mut location: ApiLocation) -> Option<String> {
        let claims = decode_token(raw)?;
        // A generic JWT is not automatically a ServiceAccount credential.
        if claims.service_account.is_none() || claims.namespace.is_none() {
            return None;
        }
        location.claim_time_state = match location.capture_time {
            Some(t) if claims.expires_at.is_some_and(|exp| t >= exp) => "expired_at_capture",
            Some(t) if claims.not_before.is_some_and(|nbf| t < nbf) => {
                "before_claim_validity_at_capture"
            }
            Some(_) if claims.expires_at.is_some() => "within_claim_time_window_at_capture",
            _ => "unknown",
        }
        .into();
        let digest = fingerprint(raw);
        let id = format!("api:token:{digest}");
        self.raw_values.insert(id.clone(), raw.into());
        location.id = hash_id(
            "api:location",
            (
                &id,
                &location.scope,
                &location.process_key,
                &location.source,
                &location.address_or_path,
                &location.evidence,
            ),
        );
        location.pod_uid = crate::net::normalize_pod_uid(location.pod_uid.as_deref());
        if let (Some(bound), Some(holder)) = (
            crate::net::normalize_pod_uid(claims.bound_pod_uid.as_deref()),
            &location.pod_uid,
        ) {
            if &bound != holder {
                location.findings.push("bound_pod_uid_mismatch".into());
            }
        }
        let token = self
            .tokens
            .entry(id.clone())
            .or_insert_with(|| ApiTokenRecord {
                id: id.clone(),
                fingerprint: digest,
                claims,
                signature: "not_verified".into(),
                ..Default::default()
            });
        if let Some(existing) = token.locations.iter_mut().find(|l| l.id == location.id) {
            existing.request_ids.extend(location.request_ids);
            existing.request_ids.sort();
            existing.request_ids.dedup();
        } else {
            token.locations.push(location);
        }
        Some(id)
    }
    pub(crate) fn candidate(&mut self, raw: &str, location: ApiLocation) -> bool {
        // A byte-carved JWT has no declared string boundary. Only corroborate a
        // credential already delimited by a typed string, header, env or file.
        if !self
            .tokens
            .contains_key(&format!("api:token:{}", fingerprint(raw)))
        {
            return false;
        }
        self.token(raw, location).is_some()
    }
    pub(crate) fn refresh(&mut self) {
        for token in self.tokens.values_mut() {
            token.locations.sort_by(|a, b| {
                (
                    &a.scope.node_name,
                    a.host_pid,
                    &a.process_key,
                    &a.source,
                    &a.address_or_path,
                    &a.id,
                )
                    .cmp(&(
                        &b.scope.node_name,
                        b.host_pid,
                        &b.process_key,
                        &b.source,
                        &b.address_or_path,
                        &b.id,
                    ))
            });
            token.request_ids = token
                .locations
                .iter()
                .flat_map(|l| l.request_ids.clone())
                .collect();
            token.request_ids.sort();
            token.request_ids.dedup();
            token.findings = token
                .locations
                .iter()
                .flat_map(|l| l.findings.clone())
                .collect();
            let pods: BTreeSet<_> = token
                .locations
                .iter()
                .filter_map(|l| l.pod_uid.as_ref())
                .collect();
            if pods.len() > 1 {
                token.findings.push("same_token_in_multiple_pods".into());
            }
            token.findings.sort();
            token.findings.dedup();
        }
    }
}
pub(crate) fn runtime_location(
    tx: &Transaction<'_>,
    rt: &rrudrok_runtime::TargetAnalysisResult,
    target: &rrudrok_core::elf_core::PodTarget,
    scope: &CaptureScope,
    capture_time: Option<i64>,
) -> ApiLocation {
    let base = ApiLocation {
        scope: scope.clone(),
        capture_time,
        host_pid: target.host_pid,
        process_key: format!("{}:{}", target.host_pid, target.starttime_ticks),
        target_id: Some(rt.target_id.clone()),
        pod_uid: target.pod_uid.clone(),
        pod_name: target.pod_name.clone(),
        namespace: target.pod_namespace.clone(),
        container_id: target.container_id.clone(),
        comm: target.executable.clone().unwrap_or_default(),
        ..Default::default()
    };
    tx.query_row(
            "SELECT process_key,pod_uid,pod_name,pod_namespace,comm FROM processes WHERE target_id=?1 AND host_pid=?2",
            params![rt.target_id,target.host_pid],|r|Ok(ApiLocation {
                process_key:r.get(0)?,pod_uid:r.get(1)?,pod_name:r.get(2)?,namespace:r.get(3)?,comm:r.get(4)?,..base.clone()
            }),
        ).unwrap_or(base)
}
/// Combine existing credential discovery with request/response observations once.
pub(crate) fn populate_credentials(
    tx: &Transaction<'_>,
    p: &WriteParams<'_>,
    inputs: crate::observations::Inputs<'_>,
) -> Result<usize> {
    let capture_id = if !p.kernel_report.isolation.scope.capture_id.is_empty() {
        p.kernel_report.isolation.scope.capture_id.clone()
    } else if !p.kernel_report.control_trace.scope.capture_id.is_empty() {
        p.kernel_report.control_trace.scope.capture_id.clone()
    } else {
        crate::v12_store::deterministic_capture_id(
            &p.kernel_report.node_name,
            &p.kernel_report.boot_id,
            &p.kernel_report.kernel.case.manifest_sha256,
            p.kernel_report.kernel.case.image_size,
        )
    };
    let scope = CaptureScope {
        capture_id,
        node_name: p.kernel_report.node_name.clone(),
        boot_id: p.kernel_report.boot_id.clone(),
    };
    let capture_time = p
        .kernel_report
        .kernel
        .case
        .started_at()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.timestamp());
    let mut b = CredentialRegistry::default();
    let mut reasons = Vec::<String>::new();
    let mut candidates = Vec::new();
    for rt in p.runtime_results {
        let Some(target) = p.pod_targets.iter().find(|t| t.target_id == rt.target_id) else {
            continue;
        };
        let holder = runtime_location(tx, rt, target, &scope, capture_time);
        if let Some(scan) = &rt.core_scan {
            for jwt in &scan.jwts {
                let mut l = holder.clone();
                l.source = jwt.source_kind.clone();
                if let Some(address) = jwt.va {
                    l.evidence.push(ApiEvidence {
                        input_id: format!("core:{}", rt.target_id),
                        address,
                        length: jwt.raw_token.len() as u64,
                        kind: "jwt_bytes".into(),
                    });
                }
                if jwt.source_kind == "process_environ" {
                    b.token(&jwt.raw_token, l);
                } else {
                    candidates.push((jwt.raw_token.clone(), l));
                }
            }
        }
        for record in rt.records.iter().filter(|r| r.kind == "go_api_token") {
            if let Some(raw) = record.payload["token"].as_str() {
                let mut l = holder.clone();
                l.source = "go_typed_string".into();
                if let Ok(e) =
                    serde_json::from_value::<Vec<ApiEvidence>>(record.payload["evidence"].clone())
                {
                    l.evidence = e;
                    b.token(raw, l);
                } else {
                    reasons.push("typed_token_evidence_invalid".into());
                }
            }
        }
    }
    // Entire captured token files provide an independent byte boundary. A file
    // in host cache has no process holder unless an independent memory link exists.
    let mut file_budget = 8usize << 20;
    for file in p.kernel_report.dcache_files.iter().filter(|f| {
        f.path.to_ascii_lowercase().contains("token")
            && f.size_bytes > 0
            && f.size_bytes <= 128 * 1024
    }) {
        if file.size_bytes as usize > file_budget {
            reasons.push("token_file_budget_exceeded".into());
            break;
        }
        file_budget -= file.size_bytes as usize;
        let Ok(bytes) = rrudrok_kernel::page_cache::recover_file_bytes(
            &p.kernel_report.kernel.case,
            file.size_bytes as u64,
            &file.extents,
        ) else {
            continue;
        };
        let Ok(raw) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let l = ApiLocation {
            scope: scope.clone(),
            capture_time,
            source: format!("kernel_token_file:{}", file.path),
            evidence: file
                .extents
                .iter()
                .map(|e| ApiEvidence {
                    input_id: "lime:primary".into(),
                    address: e.phys_addr,
                    length: e
                        .length
                        .min(file.size_bytes as u64 - e.file_offset.min(file.size_bytes as u64)),
                    kind: "physical_file_bytes".into(),
                })
                .collect(),
            ..Default::default()
        };
        b.token(raw.trim(), l);
    }
    let (requests, request_reasons) =
        api_usage::recover_requests(inputs, tx, p, &scope, capture_time, &mut b)?;
    reasons.extend(request_reasons);
    crate::lineage::populate_secret_lineage(
        tx,
        &scope.node_name,
        p.kernel_report,
        p.runtime_results,
        &mut b,
        &scope,
        capture_time,
    )?;
    let mut unresolved = 0;
    for (raw, l) in candidates {
        if !b.candidate(&raw, l) {
            unresolved += 1;
        }
    }
    if unresolved > 0 {
        reasons.push(format!(
            "unbounded_jwt_candidates_not_promoted:{unresolved}"
        ));
    }
    b.refresh();
    project_tokens(tx, &b)?;
    let count = b.tokens.len() + requests.len() + 1;
    reasons.sort();
    reasons.dedup();
    let status = if p.runtime_results.is_empty() {
        "unavailable"
    } else if reasons.is_empty() {
        "available"
    } else {
        "partial"
    };
    api_usage::write_record(
        tx,
        &hash_id("api:scope", &scope),
        "scope",
        &scope,
        serde_json::json!({"status":status,"reasons":reasons,"scope":scope}),
    )?;
    for token in b.tokens.values() {
        api_usage::write_record(
            tx,
            &hash_id("api:stored-token", (&scope, &token.id)),
            "token",
            &scope,
            token,
        )?;
    }
    for request in requests {
        api_usage::write_record(tx, &request.id, "request", &scope, &request)?;
    }
    Ok(count)
}

/// Existing secrets is a projection of the same token records consumed by API usage.
/// Raw bytes remain available only through the pre-existing credential view.
pub(crate) fn project_tokens(tx: &Transaction<'_>, registry: &CredentialRegistry) -> Result<()> {
    for token in registry.tokens.values() {
        let Some(raw) = registry.raw_values.get(&token.id) else {
            continue;
        };
        let c = &token.claims;
        let pods: BTreeSet<_> = token
            .locations
            .iter()
            .filter_map(|l| l.pod_uid.as_ref())
            .collect();
        let nodes: BTreeSet<_> = token.locations.iter().map(|l| &l.scope.node_name).collect();
        let mismatched: BTreeSet<_> = token
            .locations
            .iter()
            .filter(|l| l.findings.iter().any(|f| f == "bound_pod_uid_mismatch"))
            .filter_map(|l| l.pod_uid.as_ref())
            .collect();
        let claim_uid = crate::net::normalize_pod_uid(c.bound_pod_uid.as_deref());
        let origin = token
            .locations
            .iter()
            .find(|l| claim_uid.is_some() && l.pod_uid == claim_uid);
        let mismatch = token.findings.iter().any(|f| f == "bound_pod_uid_mismatch");
        tx.execute(
            "INSERT OR REPLACE INTO secret_lineage (
            secret_id,secret_kind,key_or_label,sha256_prefix,raw_value,
            jwt_issuer,jwt_namespace,jwt_service_account,jwt_pod_name,jwt_pod_uid,jwt_exp,
            origin_node,origin_pod_uid,origin_pod_name,origin_source,
            sighting_count,cross_pod_spread,cross_node_spread,basis_json)
            VALUES (?1,'k8s_sa_jwt',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?9,?8,?12,?13,?14,?15,?16)",
            params![
                token.id,
                format!(
                    "sa:{}/{}",
                    c.namespace.as_deref().unwrap_or(""),
                    c.service_account.as_deref().unwrap_or("")
                ),
                &token.fingerprint[..16],
                raw,
                c.issuer,
                c.namespace,
                c.service_account,
                c.bound_pod_name,
                c.bound_pod_uid,
                c.expires_at,
                origin.map(|l| &l.scope.node_name),
                "shared_credential_registry",
                token.locations.len(),
                pods.len() > 1 || mismatch,
                nodes.len() > 1,
                serde_json::json!({"identity_state":"bounded_token", "token_id":token.id,
                "signature":token.signature,"distinct_pods":pods.len(),"distinct_nodes":nodes.len(),
                "holder_mismatch":mismatch,"mismatched_holder_pods":mismatched,
                "anomaly_code":if mismatch {Some("TOKEN_POD_UID_MISMATCH")} else {None}})
                .to_string()
            ],
        )?;
        tx.execute(
            "DELETE FROM secret_sightings WHERE secret_id=?1",
            [&token.id],
        )?;
        for l in &token.locations {
            let address = l.address_or_path.clone().or_else(|| {
                l.evidence
                    .first()
                    .map(|e| format!("{}:{:#x}", e.input_id, e.address))
            });
            tx.execute("INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,pod_namespace,host_pid,comm,location_kind,address_or_path,is_origin_pod,context_preview)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![token.id,l.scope.node_name,l.pod_uid,l.pod_name,l.namespace,
                if l.host_pid==0 {None} else {Some(l.host_pid)},l.comm,l.source,address,
                claim_uid.is_some() && l.pod_uid==claim_uid,
                format!("token={} signature={}",token.id,token.signature)])?;
        }
    }
    Ok(())
}

/// Cluster token locations were already merged with scoped input references.
/// Never rerun prefix-based discovery or infer bound UID from a reused Pod name.
pub(crate) fn project_cluster_tokens(
    tx: &Transaction<'_>,
    node_dirs: &[crate::cluster::NodeProjection],
) -> Result<()> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='api_usage_records')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(());
    }
    let mut registry = CredentialRegistry::default();
    let mut stmt = tx.prepare("SELECT payload FROM api_usage_records WHERE kind='token'")?;
    for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
        let t: ApiTokenRecord = serde_json::from_str(&row?)?;
        registry
            .tokens
            .entry(t.id.clone())
            .and_modify(|old| old.locations.extend(t.locations.clone()))
            .or_insert(t);
    }
    for crate::cluster::NodeProjection { slug, rows: db, .. } in node_dirs {
        let Ok(mut stmt) = db
            .prepare("SELECT secret_id,raw_value,secret_kind FROM secret_lineage WHERE raw_value IS NOT NULL")
        else {
            continue;
        };
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let old_id: String = row.get(0)?;
            let raw: String = row.get(1)?;
            let id = format!("api:token:{}", fingerprint(&raw));
            if !registry.tokens.contains_key(&id) {
                continue;
            }
            registry.raw_values.insert(id, raw.clone());
            if old_id.starts_with("api:token:")
                || row.get::<_, String>(2)? != "k8s_sa_jwt_candidate"
            {
                continue;
            }
            // Only exact full bytes corroborate an identity found on another node.
            let scope:Option<CaptureScope>=db.query_row(
                "SELECT node_name,capture_id,boot_id FROM api_usage_records WHERE kind='scope' LIMIT 1",[],
                |r|Ok(CaptureScope {node_name:r.get(0)?,capture_id:r.get(1)?,boot_id:r.get(2)?})).ok();
            let Some(scope) = scope else {
                continue;
            };
            let mut sightings=db.prepare("SELECT pod_uid,pod_name,pod_namespace,host_pid,comm,location_kind,address_or_path FROM secret_sightings WHERE secret_id=?1")?;
            let mut observed = sightings.query([&old_id])?;
            while let Some(r) = observed.next()? {
                let pid: Option<i64> = r.get(3)?;
                let (key, target): (String, Option<String>) = pid
                    .and_then(|pid| {
                        db.query_row(
                            "SELECT process_key,target_id FROM processes WHERE host_pid=?1 LIMIT 1",
                            [pid],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .ok()
                    })
                    .unwrap_or_default();
                registry.candidate(
                    &raw,
                    ApiLocation {
                        scope: scope.clone(),
                        host_pid: pid.unwrap_or(0),
                        process_key: if key.is_empty() {
                            key
                        } else {
                            format!("{slug}:{key}")
                        },
                        target_id: target.map(|t| format!("{slug}:{t}")),
                        pod_uid: r.get(0)?,
                        pod_name: r.get(1)?,
                        namespace: r.get(2)?,
                        comm: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                        source: r.get(5)?,
                        address_or_path: r.get(6)?,
                        ..Default::default()
                    },
                );
            }
            // Remove the candidate projection now backed by a canonical identity.
            tx.execute("DELETE FROM secret_sightings WHERE secret_id IN (SELECT secret_id FROM secret_lineage WHERE raw_value=?1 AND secret_id NOT LIKE 'api:token:%')",[&raw])?;
            tx.execute("DELETE FROM secret_lineage WHERE raw_value=?1 AND secret_id NOT LIKE 'api:token:%'",[&raw])?;
        }
    }
    registry.refresh();
    // Store each capture separately so node filters and scoped references still work.
    tx.execute("DELETE FROM api_usage_records WHERE kind='token'", [])?;
    for token in registry.tokens.values() {
        let mut by_scope = BTreeMap::<String, Vec<ApiLocation>>::new();
        for l in &token.locations {
            by_scope
                .entry(serde_json::to_string(&l.scope)?)
                .or_default()
                .push(l.clone());
        }
        for locations in by_scope.into_values() {
            let scope = locations[0].scope.clone();
            let scoped = ApiTokenRecord {
                locations,
                ..token.clone()
            };
            api_usage::write_record(
                tx,
                &hash_id("api:stored-token", (&scope, &scoped.id)),
                "token",
                &scope,
                &scoped,
            )?;
        }
    }
    project_tokens(tx, &registry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V7};
    const RAW: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6cHJvZDpyZWFkZXIiLCJrdWJlcm5ldGVzLmlvIjp7InBvZCI6eyJuYW1lIjoid2ViIiwidWlkIjoiQUFCQkNDREQwMDExMjIzMzQ0NTU2Njc3ODg5OUFBQkIifX19.c2ln";
    const NO_UID: &str = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6cHJvZDpyZWFkZXIiLCJrdWJlcm5ldGVzLmlvIjp7InBvZCI6eyJuYW1lIjoid2ViIn19fQ.c2ln";
    fn location(node: &str, pod: &str) -> ApiLocation {
        ApiLocation {
            scope: CaptureScope {
                node_name: node.into(),
                capture_id: node.into(),
                boot_id: "boot".into(),
            },
            pod_uid: Some(pod.into()),
            pod_name: Some("web".into()),
            namespace: Some("prod".into()),
            source: "go_typed_string".into(),
            ..Default::default()
        }
    }
    #[test]
    fn shared_identity_compares_normalized_explicit_uids_only() {
        let mut registry = CredentialRegistry::default();
        let id = registry
            .token(RAW, location("n1", "aabbccdd-0011-2233-4455-66778899aabb"))
            .unwrap();
        registry.token(NO_UID, location("n1", "different-pod"));
        registry.refresh();
        assert!(
            registry.tokens[&id].findings.is_empty(),
            "format differences are not owner mismatches"
        );
        assert!(
            registry.tokens.values().all(|t| t.findings.is_empty()),
            "a Pod name without UID must not imply a bound UID"
        );
        let mut db = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4] {
            db.execute_batch(schema).unwrap();
        }
        let tx = db.transaction().unwrap();
        project_tokens(&tx, &registry).unwrap();
        let is_origin: i64 = tx
            .query_row(
                "SELECT is_origin_pod FROM secret_sightings WHERE secret_id=?1",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            is_origin, 1,
            "origin flags must use the same normalized UID comparison"
        );
    }
    #[test]
    fn cluster_keeps_common_token_ids_and_does_not_promote_candidates() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let dirs: Vec<(String, std::path::PathBuf)> = vec![
            ("n1".into(), a.path().to_path_buf()),
            ("n2".into(), b.path().to_path_buf()),
        ];
        let mut dest = Connection::open_in_memory().unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V7] {
            dest.execute_batch(schema).unwrap();
        }
        for (node, dir) in &dirs {
            let mut db = Connection::open(dir.join("analysis.db")).unwrap();
            for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V7] {
                db.execute_batch(schema).unwrap();
            }
            let tx = db.transaction().unwrap();
            let scope = location(node, "").scope;
            api_usage::write_record(
                &tx,
                &format!("scope:{node}"),
                "scope",
                &scope,
                serde_json::json!({"scope":scope,"status":"available"}),
            )
            .unwrap();
            let mut registry = CredentialRegistry::default();
            let holder = if node == "n1" {
                "aabbccdd-0011-2233-4455-66778899aabb"
            } else {
                "different-pod"
            };
            if node == "n1" {
                registry.token(RAW, location(node, holder));
            }
            registry.token(NO_UID, location(node, holder));
            registry.refresh();
            project_tokens(&tx, &registry).unwrap();
            for t in registry.tokens.values() {
                api_usage::write_record(
                    &tx,
                    &format!("{node}:{}", t.id),
                    "token",
                    &t.locations[0].scope,
                    t,
                )
                .unwrap();
            }
            if node == "n2" {
                tx.execute("INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix,raw_value) VALUES('exact-candidate','k8s_sa_jwt_candidate','candidate','candidate',?1)",[RAW]).unwrap();
                tx.execute("INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,pod_namespace,host_pid,location_kind,address_or_path) VALUES('exact-candidate','n2','different-pod','debug','prod',20,'core_rw_jwt','0x1000')",[]).unwrap();
            }
            // A truncated candidate may carry claims, but cannot prove ownership mismatch.
            tx.execute("INSERT INTO secret_lineage(secret_id,secret_kind,key_or_label,sha256_prefix,raw_value,jwt_namespace,jwt_service_account,jwt_pod_name,jwt_pod_uid,origin_pod_uid) VALUES('candidate','k8s_sa_jwt_candidate','candidate','candidate',?1,'prod','reader','web','claimed-uid','claimed-uid')",[&RAW[..RAW.len()-4]]).unwrap();
            tx.execute("INSERT INTO secret_sightings(secret_id,node_name,pod_uid,pod_name,location_kind) VALUES('candidate',?1,'different-pod','debug','core_rw_jwt')",[node]).unwrap();
            tx.commit().unwrap();
            let tx = dest.transaction().unwrap();
            api_usage::merge_api_usage(&tx, &db, node).unwrap();
            tx.commit().unwrap();
        }
        let tx = dest.transaction().unwrap();
        crate::lineage::merge_cluster_secret_lineage(
            &tx,
            &crate::cluster::open_legacy_catalogs(&dirs).unwrap(),
        )
        .unwrap();
        tx.commit().unwrap();
        let candidate_spread:i64=dest.query_row("SELECT cross_pod_spread FROM secret_lineage WHERE secret_kind='k8s_sa_jwt_candidate'",[],|r|r.get(0)).unwrap();
        assert_eq!(
            candidate_spread, 0,
            "unbounded candidates must not acquire confirmed spread during cluster merge"
        );
        let complete:Vec<(String,Option<String>,String)>=dest.prepare("SELECT secret_id,jwt_pod_uid,basis_json FROM secret_lineage WHERE secret_kind='k8s_sa_jwt'").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<std::result::Result<_,_>>().unwrap();
        assert_eq!(complete.len(), 2);
        let bound = complete.iter().find(|(_, uid, _)| uid.is_some()).unwrap();
        let bound_basis: serde_json::Value = serde_json::from_str(&bound.2).unwrap();
        assert_eq!(
            bound_basis["holder_mismatch"], true,
            "a matching candidate on another node must corroborate canonical identity"
        );
        let payloads: Vec<String> = dest
            .prepare("SELECT payload FROM api_usage_records WHERE kind='token'")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let token_locations: Vec<ApiLocation> = payloads
            .iter()
            .map(|p| serde_json::from_str::<ApiTokenRecord>(p).unwrap())
            .filter(|t| t.id == bound.0)
            .flat_map(|t| t.locations)
            .collect();
        assert!(
            token_locations.iter().any(|l| l.scope.node_name == "n2"
                && l.findings.iter().any(|f| f == "bound_pod_uid_mismatch")),
            "API view must consume the same corroborated cluster locations"
        );
        let duplicate:i64=dest.query_row("SELECT count(*) FROM secret_lineage WHERE secret_kind='k8s_sa_jwt_candidate' AND raw_value=?1",[RAW],|r|r.get(0)).unwrap();
        assert_eq!(duplicate, 0);

        assert!(complete
            .iter()
            .all(|(id, _, _)| id.starts_with("api:token:")));
        let unbound = complete.iter().find(|(_, uid, _)| uid.is_none()).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&unbound.2).unwrap()["holder_mismatch"],
            false
        );
    }
}
