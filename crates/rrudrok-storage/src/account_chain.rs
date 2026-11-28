//! Cross-account Kubernetes evidence. A workload reference is a candidate
//! relationship until the ServiceAccount creation request is recovered.
use crate::{
    api_usage::{ApiRequestRecord, ApiUsageView},
    reader::{AnalysisReader, QueryFilter},
};
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AccountRequestEvidence {
    #[serde(default, skip_serializing)]
    pub capture_id: String,
    pub request_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub host_pid: i64,
    pub token_id: String,
    pub method: String,
    pub url: String,
    pub http_status: Option<u16>,
    pub request_address: Option<u64>,
    pub response_address: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AccountReferenceEvidence {
    pub session_id: String,
    pub pod_uid: String,
    pub address_or_offset: Option<String>,
    pub source_kind: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AccountChainView {
    pub namespace: String,
    pub source_account: String,
    pub new_account_candidate: String,
    pub source_request: AccountRequestEvidence,
    pub workload_account_reference: Option<AccountReferenceEvidence>,
    pub new_account_request: AccountRequestEvidence,
    pub serviceaccount_creation: String,
    pub relation: String,
    pub limits: Vec<String>,
}

#[derive(Debug, Clone)]
struct WorkloadReference {
    node: String,
    pod_uid: String,
    session_id: String,
    address_or_offset: Option<String>,
    source_kind: String,
    preview: String,
}

fn account_name_in_workload(preview: &str, name: &str) -> bool {
    // Require a JSON field boundary, not an arbitrary account-name substring.
    let field = format!("\"serviceAccountName\":\"{name}\"");
    preview.contains(&field)
}

fn evidence(request: &ApiRequestRecord) -> AccountRequestEvidence {
    AccountRequestEvidence {
        capture_id: request.scope.capture_id.clone(),
        request_id: request.id.clone(),
        node_name: request.scope.node_name.clone(),
        boot_id: request.scope.boot_id.clone(),
        pod_uid: request.holder.pod_uid.clone(),
        pod_name: request.holder.pod_name.clone(),
        host_pid: request.holder.host_pid,
        token_id: request.token_id.clone(),
        method: request.artifact.method.clone(),
        url: request.artifact.url.clone(),
        http_status: request.artifact.response.as_ref().map(|r| r.status),
        request_address: request.artifact.request_address,
        response_address: request.artifact.response.as_ref().and_then(|r| r.address),
    }
}

fn same_capture(a: &ApiRequestRecord, b: &ApiRequestRecord) -> bool {
    !a.scope.capture_id.is_empty()
        && a.scope.capture_id == b.scope.capture_id
        && !a.scope.node_name.is_empty()
        && a.scope.node_name.eq_ignore_ascii_case(&b.scope.node_name)
        && a.scope.boot_id.eq_ignore_ascii_case(&b.scope.boot_id)
        && !a.scope.boot_id.is_empty()
}

fn is_workload_create(request: &ApiRequestRecord, namespace: &str) -> bool {
    request.artifact.method.eq_ignore_ascii_case("POST")
        && request.api.as_ref().is_some_and(|api| {
            api.namespace.as_deref() == Some(namespace)
                && matches!(
                    api.resource.as_deref(),
                    Some(
                        "pods"
                            | "daemonsets"
                            | "deployments"
                            | "statefulsets"
                            | "jobs"
                            | "cronjobs"
                    )
                )
                && api.operation == "create"
        })
}

fn is_named_serviceaccount_create(
    request: &ApiRequestRecord,
    namespace: &str,
    account: &str,
) -> bool {
    request.artifact.method.eq_ignore_ascii_case("POST")
        && request
            .artifact
            .response
            .as_ref()
            .is_none_or(|response| response.status == 201)
        && request.api.as_ref().is_some_and(|api| {
            api.namespace.as_deref() == Some(namespace)
                && api.resource.as_deref() == Some("serviceaccounts")
                && api.operation == "create"
        })
        && request.artifact.body_object.as_ref().is_some_and(|object| {
            object.kind.as_deref() == Some("ServiceAccount")
                && object.name.as_deref() == Some(account)
                && object.namespace.as_deref().is_none_or(|ns| ns == namespace)
        })
}

fn choose_request<'a>(
    requests: impl Iterator<Item = &'a ApiRequestRecord>,
) -> Option<&'a ApiRequestRecord> {
    requests.max_by_key(|r| {
        (
            r.artifact
                .response
                .as_ref()
                .is_some_and(|v| (200..300).contains(&v.status)),
            r.artifact.response.is_some(),
            r.id.as_str(),
        )
    })
}

fn derive(
    api: &ApiUsageView,
    references: &[WorkloadReference],
    filter: &QueryFilter,
) -> Vec<AccountChainView> {
    let mut flows = Vec::new();
    for target in &api.tokens {
        let (Some(namespace), Some(account)) = (
            target.claims.namespace.as_deref(),
            target.claims.service_account.as_deref(),
        ) else {
            continue;
        };
        if filter
            .service_account
            .as_deref()
            .is_some_and(|wanted| wanted != format!("{namespace}/{account}"))
        {
            continue;
        }
        let target_request = choose_request(api.requests.iter().filter(|r| {
            r.token_id == target.id
                && r.api.as_ref().and_then(|a| a.namespace.as_deref()) == Some(namespace)
                && target
                    .claims
                    .bound_pod_uid
                    .as_deref()
                    .is_none_or(|uid| r.holder.pod_uid.as_deref() == Some(uid))
        }));
        let Some(target_request) = target_request else {
            continue;
        };
        let Some(target_pod_uid) = target_request.holder.pod_uid.as_deref() else {
            continue;
        };

        for source in &api.tokens {
            let Some(source_name) = source.claims.service_account.as_deref() else {
                continue;
            };
            if source.id == target.id
                || source_name == account
                || source.claims.namespace.as_deref() != Some(namespace)
            {
                continue;
            }
            let direct_creation = choose_request(api.requests.iter().filter(|r| {
                r.token_id == source.id
                    && is_named_serviceaccount_create(r, namespace, account)
                    && r.holder
                        .pod_uid
                        .as_deref()
                        .is_some_and(|uid| uid != target_pod_uid)
                    && same_capture(r, target_request)
            }));
            let workload_request = choose_request(api.requests.iter().filter(|r| {
                r.token_id == source.id
                    && is_workload_create(r, namespace)
                    && r.holder
                        .pod_uid
                        .as_deref()
                        .is_some_and(|uid| uid != target_pod_uid)
                    && same_capture(r, target_request)
            }));
            let Some(source_request) = direct_creation.or(workload_request) else {
                continue;
            };
            let Some(source_pod_uid) = source_request.holder.pod_uid.as_deref() else {
                continue;
            };
            let reference = references.iter().find(|reference| {
                reference
                    .node
                    .eq_ignore_ascii_case(&source_request.scope.node_name)
                    && reference.pod_uid == source_pod_uid
                    && account_name_in_workload(&reference.preview, account)
            });
            if direct_creation.is_none() && reference.is_none() {
                continue;
            }
            let sa_create_seen = api.requests.iter().any(|r| {
                r.token_id == source.id
                    && r.holder.pod_uid.as_deref() == Some(source_pod_uid)
                    && same_capture(r, target_request)
                    && r.artifact.method.eq_ignore_ascii_case("POST")
                    && r.api.as_ref().is_some_and(|a| {
                        a.namespace.as_deref() == Some(namespace)
                            && a.resource.as_deref() == Some("serviceaccounts")
                    })
            });
            let mut limits = vec![
                "token_signature_not_verified".to_string(),
                "request_order_not_verified_from_memory".to_string(),
            ];
            if direct_creation.is_some() {
                if source_request.artifact.response.is_none() {
                    limits.push("serviceaccount_create_response_not_observed".to_string());
                }
                let request_uid = source_request
                    .artifact
                    .body_object
                    .as_ref()
                    .and_then(|o| o.uid.as_deref());
                if request_uid.is_none()
                    || request_uid != target.claims.service_account_uid.as_deref()
                {
                    limits.push("serviceaccount_uid_not_correlated".to_string());
                }
            } else {
                limits.push("workload_reference_not_bound_to_specific_post_body".to_string());
                if !sa_create_seen {
                    limits.push("serviceaccount_create_request_not_recovered".to_string());
                } else {
                    limits.push("serviceaccount_create_target_name_not_verified".to_string());
                }
            }
            if target_request.artifact.response.is_none() {
                limits.push("new_account_request_response_not_observed".to_string());
            }
            flows.push(AccountChainView {
                namespace: namespace.to_string(),
                source_account: source_name.to_string(),
                new_account_candidate: account.to_string(),
                source_request: evidence(source_request),
                workload_account_reference: reference.map(|reference| AccountReferenceEvidence {
                    session_id: reference.session_id.clone(),
                    pod_uid: reference.pod_uid.clone(),
                    address_or_offset: reference.address_or_offset.clone(),
                    source_kind: reference.source_kind.clone(),
                }),
                new_account_request: evidence(target_request),
                serviceaccount_creation: if direct_creation.is_some() {
                    if source_request.artifact.response.is_some() {
                        "named_request_with_201_response"
                    } else {
                        "named_request_without_response"
                    }
                } else if sa_create_seen {
                    "unattributed_request_candidate"
                } else {
                    "not_recovered"
                }
                .to_string(),
                relation: if direct_creation.is_some() {
                    if source_request.artifact.response.is_some()
                        && target_request
                            .artifact
                            .response
                            .as_ref()
                            .is_some_and(|r| (200..300).contains(&r.status))
                    {
                        "named_create_and_token_use_memory_correlation"
                    } else {
                        "partial_memory_correlation"
                    }
                } else {
                    "partial_memory_correlation"
                }
                .to_string(),
                limits,
            });
        }
    }
    flows.sort_by(|a, b| {
        (&a.namespace, &a.new_account_candidate, &a.source_account).cmp(&(
            &b.namespace,
            &b.new_account_candidate,
            &b.source_account,
        ))
    });
    flows
}

impl AnalysisReader {
    pub fn account_chains(&self, filter: &QueryFilter) -> Result<Vec<AccountChainView>> {
        let mut stmt=self.conn.prepare("SELECT record_json,capture_id FROM service_account_chains WHERE (?1 IS NULL OR lower(node_name)=lower(?1)) AND (?2 IS NULL OR account_namespace||'/'||service_account=?2) ORDER BY chain_index LIMIT ?3 OFFSET ?4")?;
        let mut rows = stmt.query(params![
            filter.node,
            filter.service_account,
            i64::try_from(filter.effective_limit()).unwrap_or(i64::MAX),
            filter.offset
        ])?;
        let mut result = Vec::new();
        while let Some(r) = rows.next()? {
            let mut item: AccountChainView = serde_json::from_str(r.get_ref(0)?.as_str()?)?;
            item.source_request.capture_id = r.get(1)?;
            item.new_account_request.capture_id = item.source_request.capture_id.clone();
            result.push(item);
        }
        Ok(result)
    }
    pub(crate) fn derive_account_chains(
        &self,
        filter: &QueryFilter,
    ) -> Result<Vec<AccountChainView>> {
        if !self.caps.has_table("api_usage_records") || !self.caps.has_table("session_buffers") {
            return Ok(Vec::new());
        }
        let api = self.api_usage(
            &QueryFilter {
                all: true,
                node: filter.node.clone(),
                ..Default::default()
            },
            None,
            None,
        )?;
        let mut stmt = self.conn.prepare(
            "SELECT node_name, pod_uid, session_id, address_or_offset, source_kind, preview_utf8
             FROM session_buffers WHERE pod_uid IS NOT NULL AND preview_utf8 LIKE '%serviceAccountName%'",
        )?;
        let references = stmt
            .query_map(params![], |row| {
                Ok(WorkloadReference {
                    node: row.get(0)?,
                    pod_uid: row.get(1)?,
                    session_id: row.get(2)?,
                    address_or_offset: row.get(3)?,
                    source_kind: row.get(4)?,
                    preview: row.get(5)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let flows = derive(&api, &references, filter);
        Ok(flows
            .into_iter()
            .skip(filter.offset)
            .take(filter.effective_limit())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{api_usage::ApiTokenRecord, credentials::ApiLocation};
    use rrudrok_core::{
        api_usage::{ApiObjectIdentity, ApiTarget, RequestArtifact, ResponseArtifact, TokenClaims},
        control_socket::CaptureScope,
    };

    fn request(
        id: &str,
        token: &str,
        pod: &str,
        uid: &str,
        method: &str,
        resource: &str,
        status: u16,
    ) -> ApiRequestRecord {
        ApiRequestRecord {
            id: id.into(),
            token_id: token.into(),
            scope: CaptureScope {
                capture_id: "cap-1".into(),
                node_name: "node".into(),
                boot_id: "boot".into(),
            },
            holder: ApiLocation {
                pod_uid: Some(uid.into()),
                pod_name: Some(pod.into()),
                host_pid: 42,
                ..Default::default()
            },
            artifact: RequestArtifact {
                method: method.into(),
                url: format!("/api/v1/namespaces/team/{resource}"),
                response: Some(ResponseArtifact {
                    status,
                    ..Default::default()
                }),
                ..Default::default()
            },
            api: Some(ApiTarget {
                namespace: Some("team".into()),
                resource: Some(resource.into()),
                operation: if method == "POST" { "create" } else { "get" }.into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn joins_only_same_capture_and_exact_workload_account_reference() {
        let api = ApiUsageView {
            tokens: vec![
                ApiTokenRecord {
                    id: "entry".into(),
                    claims: TokenClaims {
                        namespace: Some("team".into()),
                        service_account: Some("entry-sa".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ApiTokenRecord {
                    id: "new".into(),
                    claims: TokenClaims {
                        namespace: Some("team".into()),
                        service_account: Some("new-sa".into()),
                        bound_pod_uid: Some("proof-uid".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ],
            requests: vec![
                request(
                    "create-workload",
                    "entry",
                    "attacker",
                    "attacker-uid",
                    "POST",
                    "daemonsets",
                    201,
                ),
                request(
                    "use-account",
                    "new",
                    "proof",
                    "proof-uid",
                    "GET",
                    "configmaps",
                    200,
                ),
            ],
            ..Default::default()
        };
        let reference = WorkloadReference {
            node: "node".into(),
            pod_uid: "attacker-uid".into(),
            session_id: "sess:1".into(),
            address_or_offset: Some("0x1000".into()),
            source_kind: "core_rw_buffer".into(),
            preview: r#"{"serviceAccountName":"new-sa"}"#.into(),
        };
        let flows = derive(
            &api,
            std::slice::from_ref(&reference),
            &QueryFilter::default(),
        );
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].serviceaccount_creation, "not_recovered");
        assert_eq!(flows[0].new_account_request.http_status, Some(200));
        assert!(flows[0]
            .limits
            .contains(&"serviceaccount_create_request_not_recovered".to_string()));

        let mut other_boot = api.clone();
        other_boot.requests[1].scope.boot_id = "other".into();
        assert!(derive(
            &other_boot,
            std::slice::from_ref(&reference),
            &QueryFilter::default()
        )
        .is_empty());

        let mut other_capture = api.clone();
        other_capture.requests[1].scope.capture_id = "cap-other".into();
        assert!(derive(
            &other_capture,
            std::slice::from_ref(&reference),
            &QueryFilter::default()
        )
        .is_empty());

        let mut wrong_reference = reference;
        wrong_reference.preview = r#"{"serviceAccountName":"new-sa-other"}"#.into();
        assert!(derive(&api, &[wrong_reference], &QueryFilter::default()).is_empty());
    }

    #[test]
    fn named_serviceaccount_post_requires_matching_body_and_response() {
        let mut create = request(
            "create-account",
            "entry",
            "attacker",
            "attacker-uid",
            "POST",
            "serviceaccounts",
            201,
        );
        create.artifact.body_object = Some(ApiObjectIdentity {
            kind: Some("ServiceAccount".into()),
            name: Some("new-sa".into()),
            namespace: Some("team".into()),
            ..Default::default()
        });
        let mut api = ApiUsageView {
            tokens: vec![
                ApiTokenRecord {
                    id: "entry".into(),
                    claims: TokenClaims {
                        namespace: Some("team".into()),
                        service_account: Some("entry-sa".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ApiTokenRecord {
                    id: "new".into(),
                    claims: TokenClaims {
                        namespace: Some("team".into()),
                        service_account: Some("new-sa".into()),
                        bound_pod_uid: Some("proof-uid".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ],
            requests: vec![
                create,
                request(
                    "use-account",
                    "new",
                    "proof",
                    "proof-uid",
                    "GET",
                    "configmaps",
                    200,
                ),
            ],
            ..Default::default()
        };
        let rows = derive(&api, &[], &QueryFilter::default());
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].serviceaccount_creation,
            "named_request_with_201_response"
        );
        assert!(rows[0].workload_account_reference.is_none());
        assert!(rows[0]
            .limits
            .contains(&"serviceaccount_uid_not_correlated".to_string()));

        api.requests[0].artifact.body_object.as_mut().unwrap().name = Some("different".into());
        assert!(derive(&api, &[], &QueryFilter::default()).is_empty());
        api.requests[0].artifact.body_object.as_mut().unwrap().name = Some("new-sa".into());
        api.requests[0].artifact.response.as_mut().unwrap().status = 403;
        assert!(derive(&api, &[], &QueryFilter::default()).is_empty());
        api.requests[0].artifact.response = None;
        let partial = derive(&api, &[], &QueryFilter::default());
        assert_eq!(partial.len(), 1);
        assert_eq!(
            partial[0].serviceaccount_creation,
            "named_request_without_response"
        );
        assert_eq!(partial[0].relation, "partial_memory_correlation");

        api.requests[0].artifact.response = Some(ResponseArtifact {
            status: 201,
            ..Default::default()
        });
        api.requests[1].artifact.response.as_mut().unwrap().status = 401;
        let denied_use = derive(&api, &[], &QueryFilter::default());
        assert_eq!(denied_use.len(), 1);
        assert_eq!(denied_use[0].relation, "partial_memory_correlation");
    }
}
