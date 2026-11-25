//! Join a completed API audit event to a Go client in this node's capture.
use crate::api_usage::ApiRequestRecord;
use anyhow::Result;
use rusqlite::{params, Transaction};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn response_id(request: &ApiRequestRecord) -> Option<&str> {
    let artifact = &request.artifact;
    let response = artifact.response.as_ref()?;
    let holder = &request.holder;
    if artifact.source != "go_typed_request"
        || artifact.method != "GET"
        || response.status != 200
        || artifact.request_address? == 0
        || response.address? == 0
        || request.scope != holder.scope
        || holder.process_key.is_empty()
        || holder.target_id.as_deref()?.is_empty()
        || holder.pod_uid.as_deref()?.is_empty()
        || holder.host_pid <= 0
        || ![&artifact.evidence, &response.evidence]
            .iter()
            .all(|ev| ev.iter().any(|p| p.length > 0 && !p.input_id.is_empty()))
    {
        return None;
    }
    let mut ids = response
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("audit-id"))
        .flat_map(|(_, values)| values.iter());
    let id = ids.next()?;
    ids.next().is_none().then_some(id)
}

fn request_uri(url: &str) -> Option<&str> {
    let (_, path) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?
        .split_once('/')?;
    url.get(url.len().checked_sub(path.len() + 1)?..)
}

fn socket(tx: &Transaction<'_>, req: &ApiRequestRecord, tls: Option<u64>) -> Result<Option<Value>> {
    let Some(address) = tls.filter(|v| *v != 0) else {
        return Ok(None);
    };
    let mut stmt = tx.prepare("SELECT session_id, fd, sock_address, local_endpoint, remote_endpoint FROM session_buffers
        WHERE node_name=?1 AND process_key=?2 AND target_id=?3 AND pod_uid=?4 AND source_kind='go_http_client'
        AND json_extract(basis_json,'$.record_kind')='http_persist_conn' AND json_extract(basis_json,'$.socket_status')='linked'
        AND json_extract(basis_json,'$.tls_state_address')=?5 AND fd IS NOT NULL AND sock_address IS NOT NULL LIMIT 2")?;
    let mut rows = stmt.query(params![
        req.scope.node_name,
        req.holder.process_key,
        req.holder.target_id,
        req.holder.pod_uid,
        address
    ])?;
    let Some(r) = rows.next()? else {
        return Ok(None);
    };
    let value = json!({"session_id":r.get::<_,String>(0)?,"fd":r.get::<_,i64>(1)?,"sock_address":r.get::<_,String>(2)?,
        "local_endpoint":r.get::<_,Option<String>>(3)?,"remote_endpoint":r.get::<_,Option<String>>(4)?,"tls_state_address":address});
    Ok(rows.next()?.is_none().then_some(value))
}

pub(crate) fn link(tx: &Transaction<'_>, node: &str, boot: &str, run: &str) -> Result<()> {
    if node.is_empty() || boot.is_empty() {
        return Ok(());
    }
    let mut audits = BTreeMap::<String, Vec<(String, Value)>>::new();
    let mut stmt = tx.prepare("SELECT chain_id,basis_json FROM cross_layer_chains WHERE src_node=? AND chain_kind='k8s_pod_list_audit'")?;
    let mut rows = stmt.query([node])?;
    while let Some(row) = rows.next()? {
        let basis: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
        if let Some(id) = basis["audit_id"].as_str() {
            audits
                .entry(id.into())
                .or_default()
                .push((row.get(0)?, basis));
        }
    }
    if audits.is_empty() {
        return Ok(());
    }
    let mut clients = BTreeMap::<String, Vec<ApiRequestRecord>>::new();
    let mut stmt = tx.prepare("SELECT payload FROM api_usage_records WHERE node_name=?1 AND boot_id=?2 AND capture_id=?3 AND kind='request'")?;
    let mut rows = stmt.query(params![node, boot, run])?;
    while let Some(row) = rows.next()? {
        let req: ApiRequestRecord = serde_json::from_str(&row.get::<_, String>(0)?)?;
        if req.scope.node_name != node || req.scope.boot_id != boot || req.scope.capture_id != run {
            continue;
        }
        if let Some(id) = response_id(&req).filter(|id| audits.contains_key(*id)) {
            clients.entry(id.to_string()).or_default().push(req);
        }
    }
    for (id, records) in clients {
        let [req] = records.as_slice() else { continue };
        let [(audit_chain, audit)] = audits[&id].as_slice() else {
            continue;
        };
        let holder = &req.holder;
        if holder.pod_uid.as_deref() != audit["bound_pod_uid"].as_str()
            || request_uri(&req.artifact.url) != audit["request_uri"].as_str()
        {
            continue;
        }
        let response = req
            .artifact
            .response
            .as_ref()
            .expect("required by response_id");
        let kernel = socket(tx, req, response.tls_state_address)?;
        let basis = json!({"source":"go_response_and_apiserver_audit","boot_id":boot,"capture_id":run,"audit":audit,"audit_chain":audit_chain,
            "api_request_id":req.id,"pod_uid":holder.pod_uid,"process_key":holder.process_key,"target_id":holder.target_id,"method":req.artifact.method,
            "url":req.artifact.url,"request_address":req.artifact.request_address,"response_address":response.address,"response_status":response.status,
            "response_audit_id":id,"request_evidence":req.artifact.evidence,"response_evidence":response.evidence,"kernel_socket":kernel});
        tx.execute("INSERT INTO cross_layer_chains(chain_id,scope,chain_kind,src_node,dst_node,dst_pod_uid,dst_pod_name,dst_pid,dst_comm,payload_summary,confidence,basis_json)
            VALUES (?1,'intra_node','go_k8s_pod_list',?2,?2,?3,?4,?5,?6,?7,'HIGH',?8)", params![format!("chain:pod-list:{id}"),node,holder.pod_uid,holder.pod_name,holder.host_pid,holder.comm,
                "Typed Go response and API server audit event identify the same successful Pod list.",basis.to_string()])?;
    }
    Ok(())
}
