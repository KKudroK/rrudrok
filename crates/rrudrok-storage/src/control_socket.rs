use crate::{
    reader::{AnalysisReader, QueryFilter},
    writer::{BinPackWriter, JsonlPackWriter},
};
use anyhow::Result;
use rrudrok_core::control_socket::*;
use rusqlite::{params, Connection, Transaction};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlSocketView {
    pub feature_status: String,
    pub reasons: Vec<String>,
    pub connections: Vec<ControlConnection>,
    pub calls: Vec<ControlCall>,
    pub evidence: Vec<ControlEvidenceChunk>,
}
#[derive(Debug, Default)]
pub(crate) struct ControlTraceWriteSummary {
    pub records: usize,
    pub bytes: usize,
}
fn store_record(
    tx: &Transaction<'_>,
    pack: &mut JsonlPackWriter,
    table: &str,
    id: &str,
    connection: &str,
    node: &str,
    value: &Value,
) -> Result<()> {
    let (offset, len, sha) = pack.append_value(value)?;
    tx.execute(&format!("INSERT INTO {table}(id,connection_id,node_name,detail_file,byte_offset,byte_length) VALUES (?1,?2,?3,'records/details.jsonl',?4,?5)"),params![id,connection,node,offset,len])?;
    tx.execute("INSERT INTO record_refs(record_id,kind,engine,input_id,path,byte_offset,byte_length,sha256,schema_version) VALUES (?1,?2,'kernel','lime:primary','records/details.jsonl',?3,?4,?5,5)",params![id,table,offset,len,sha])?;
    Ok(())
}
pub(crate) fn persist_control_trace(
    tx: &Transaction<'_>,
    trace: &ControlTrace,
    details: &mut JsonlPackWriter,
    blobs: &mut BinPackWriter,
) -> Result<ControlTraceWriteSummary> {
    let status = if trace
        .diagnostics
        .iter()
        .any(|r| r.starts_with("missing_isf_field:"))
    {
        "unavailable"
    } else if trace.diagnostics.is_empty() {
        "available"
    } else {
        "partial"
    };
    let node = if trace.scope.node_name.is_empty() {
        trace
            .connections
            .first()
            .map(|c| c.scope.node_name.as_str())
            .unwrap_or("unknown")
    } else {
        &trace.scope.node_name
    };
    tx.execute("INSERT INTO capabilities(engine,feature,target_id,status,completeness) VALUES ('kernel','control_sockets',?1,?2,?3)",params![node,status,serde_json::to_string(&trace.diagnostics)?])?;
    let mut summary = ControlTraceWriteSummary::default();
    let mut connections = trace.connections.clone();
    connections.sort_by(|a, b| {
        (
            &a.scope.node_name,
            &a.candidate_paths,
            a.server_socket,
            &a.id,
        )
            .cmp(&(
                &b.scope.node_name,
                &b.candidate_paths,
                b.server_socket,
                &b.id,
            ))
    });
    for c in &mut connections {
        c.holders.sort_by(|a, b| {
            (a.host_pid, &a.process_key, a.socket).cmp(&(b.host_pid, &b.process_key, b.socket))
        });
        for h in &mut c.holders {
            if let Some(uid) = &h.pod_uid {
                let mut s=tx.prepare("SELECT DISTINCT pod_name,pod_namespace FROM pod_inventory WHERE pod_uid=?1 AND pod_name IS NOT NULL")?;
                let identities = s
                    .query_map([uid], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                if identities.len() == 1 {
                    h.pod_name = Some(identities[0].0.clone());
                    h.namespace = identities[0].1.clone();
                }
            }
            tx.execute(
                "INSERT INTO control_socket_owners VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    c.id,
                    format!("{:#x}", h.socket),
                    h.process_key,
                    h.host_pid,
                    h.pod_uid,
                    h.pod_name,
                    h.namespace
                ],
            )?;
        }
        store_record(
            tx,
            details,
            "control_socket_connections",
            &c.id,
            &c.id,
            &c.scope.node_name,
            &serde_json::to_value(&c)?,
        )?;
        summary.records += 1;
    }
    let mut sorted_evidence = trace.evidence.clone();
    sorted_evidence.sort_by(|a, b| {
        (&a.connection_id, a.socket, &a.queue, a.ordinal, &a.id).cmp(&(
            &b.connection_id,
            b.socket,
            &b.queue,
            b.ordinal,
            &b.id,
        ))
    });
    for e in &sorted_evidence {
        let mut metadata = e.clone();
        metadata.input_id = "lime:primary".into();
        for span in &mut metadata.spans {
            if !span.bytes.is_empty() {
                let (offset, length, sha256) = blobs.append_bytes(&span.bytes)?;
                summary.bytes += span.bytes.len();
                span.blob = Some(BlobReference {
                    file: "blobs/captured.bin".into(),
                    offset,
                    length,
                    sha256,
                });
                span.bytes.clear();
            }
        }
        let node = connections
            .iter()
            .find(|c| c.id == e.connection_id)
            .map(|c| c.scope.node_name.as_str())
            .unwrap_or("");
        store_record(
            tx,
            details,
            "control_socket_evidence",
            &e.id,
            &e.connection_id,
            node,
            &serde_json::to_value(metadata)?,
        )?;
        summary.records += 1;
    }
    let mut sorted_calls = trace.calls.clone();
    sorted_calls.sort_by(|a, b| (&a.connection_id, &a.id).cmp(&(&b.connection_id, &b.id)));
    for call in &sorted_calls {
        let mut call = call.clone();
        let connection = connections.iter().find(|c| c.id == call.connection_id);
        if let Some(target) = call.target_container_id.as_ref().filter(|s| s.len() >= 12) {
            let mut s=tx.prepare("SELECT DISTINCT pod_uid FROM processes WHERE container_id=?1 AND pod_uid IS NOT NULL")?;
            let identities = s
                .query_map([target], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if identities.len() == 1 {
                call.target_pod = Some(identities[0].clone());
                if let Some(c) = connection {
                    let sources: BTreeSet<_> = c
                        .holders
                        .iter()
                        .filter(|h| Some(h.socket) != c.server_socket)
                        .filter_map(|h| h.pod_uid.as_ref())
                        .collect();
                    if sources.len() == 1 {
                        call.cross_pod_target = Some(*sources.first().unwrap() != &identities[0]);
                    }
                }
            }
        }
        let node = connection.map(|c| c.scope.node_name.as_str()).unwrap_or("");
        store_record(
            tx,
            details,
            "control_socket_calls",
            &call.id,
            &call.connection_id,
            node,
            &serde_json::to_value(&call)?,
        )?;
        summary.records += 1;
    }
    Ok(summary)
}
fn read_value(db: &Connection, base: &Path, path: &str, offset: u64, len: u64) -> Result<Value> {
    anyhow::ensure!(len <= 16 << 20, "Control metadata record exceeds budget");
    let b = crate::result_store::read_range(db, base, path, offset, len as usize)?;
    let mut value: Value = serde_json::from_slice(&b)?;
    // Merged records still belong to their original node bundle.
    if let Some(prefix) = path.strip_suffix("records/details.jsonl") {
        if let Some(spans) = value.get_mut("spans").and_then(Value::as_array_mut) {
            for span in spans {
                if let Some(file) = span.pointer_mut("/blob/file") {
                    if let Some(s) = file.as_str() {
                        *file = Value::String(format!("{prefix}{s}"));
                    }
                }
            }
        }
    }
    Ok(value)
}
fn read_rows<T: DeserializeOwned>(reader: &AnalysisReader, table: &str) -> Result<Vec<T>> {
    let mut s = reader.conn.prepare(&format!(
        "SELECT detail_file,byte_offset,byte_length FROM {table} ORDER BY id"
    ))?;
    let rows = s.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u64>(1)?,
            r.get::<_, u64>(2)?,
        ))
    })?;
    rows.map(|r| {
        let (p, o, l) = r?;
        Ok(serde_json::from_value(read_value(
            &reader.conn,
            &reader.out_dir,
            &p,
            o,
            l,
        )?)?)
    })
    .collect()
}
impl AnalysisReader {
    pub fn control_sockets(&self, filter: &QueryFilter) -> Result<ControlSocketView> {
        let target = self.resolve_target_filter(filter)?;
        if !self.caps.has_table("control_socket_connections") {
            return Ok(ControlSocketView {
                feature_status: "unavailable".into(),
                reasons: vec!["raw_not_preserved".into()],
                ..Default::default()
            });
        }
        let mut connections: Vec<ControlConnection> =
            read_rows(self, "control_socket_connections")?;
        connections.retain(|c| {
            filter.node.as_ref().is_none_or(|n| n == &c.scope.node_name)
                && c.holders.iter().any(|h| {
                    filter.pid.is_none_or(|p| p == h.host_pid)
                        && target
                            .as_ref()
                            .is_none_or(|t| t.matches_process(&c.scope, &h.process_key))
                        && filter.pod.as_ref().is_none_or(|p| {
                            Some(p) == h.pod_uid.as_ref()
                                || Some(p) == h.pod_name.as_ref()
                                || *p
                                    == format!(
                                        "{}/{}",
                                        h.namespace.as_deref().unwrap_or(""),
                                        h.pod_name.as_deref().unwrap_or("")
                                    )
                        })
                })
                || (c.holders.is_empty()
                    && filter.pod.is_none()
                    && filter.pid.is_none()
                    && filter.target_id.is_none()
                    && filter.node.as_ref().is_none_or(|n| n == &c.scope.node_name))
        });
        let connections: Vec<_> = connections
            .into_iter()
            .skip(filter.offset)
            .take(filter.effective_limit())
            .collect();
        let ids: BTreeSet<_> = connections.iter().map(|c| c.id.as_str()).collect();
        let calls: Vec<ControlCall> = read_rows(self, "control_socket_calls")?;
        let evidence: Vec<ControlEvidenceChunk> = if filter.detail {
            read_rows(self, "control_socket_evidence")?
        } else {
            vec![]
        };
        let mut statuses = vec![];
        let mut reasons = vec![];
        if self.caps.has_col("capabilities", "completeness") {
            let mut statement=self.conn.prepare("SELECT target_id,status,completeness FROM capabilities WHERE engine='kernel' AND feature='control_sockets'")?;
            let rows = statement.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })?;
            for row in rows {
                let (node, status, details) = row?;
                if filter.node.as_ref().is_none_or(|n| n == &node) {
                    statuses.push(status);
                    if let Some(details) = details {
                        reasons.extend(serde_json::from_str::<Vec<String>>(&details)?);
                    }
                }
            }
        }
        let feature_status = if !statuses.is_empty() && statuses.iter().all(|s| s == "unavailable")
        {
            "unavailable"
        } else if statuses.iter().any(|s| s != "available") {
            "partial"
        } else {
            "available"
        };
        reasons.sort();
        reasons.dedup();
        Ok(ControlSocketView {
            feature_status: feature_status.into(),
            reasons,
            calls: calls
                .into_iter()
                .filter(|c| ids.contains(c.connection_id.as_str()))
                .collect(),
            evidence: evidence
                .into_iter()
                .filter(|e| ids.contains(e.connection_id.as_str()))
                .collect(),
            connections,
        })
    }
    pub fn inspect_control(&self, id: &str) -> Result<Value> {
        for table in [
            "control_socket_connections",
            "control_socket_calls",
            "control_socket_evidence",
        ] {
            if !self.caps.has_table(table) {
                continue;
            }
            let mut s = self.conn.prepare(&format!(
                "SELECT detail_file,byte_offset,byte_length FROM {table} WHERE id=?1"
            ))?;
            if let Ok((p, o, l)) = s.query_row([id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            }) {
                return read_value(&self.conn, &self.out_dir, &p, o, l);
            }
        }
        anyhow::bail!("No control record matching '{id}'")
    }
}
pub(crate) fn merge_control_tables(
    tx: &Transaction<'_>,
    source: &Connection,
    prefix: &str,
) -> Result<()> {
    if !crate::result_store::has_table(source, "control_socket_connections") {
        return Ok(());
    }
    for table in [
        "control_socket_connections",
        "control_socket_evidence",
        "control_socket_calls",
    ] {
        let mut s = source.prepare(&format!(
            "SELECT id,connection_id,node_name,detail_file,byte_offset,byte_length FROM {table}"
        ))?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            tx.execute(
                &format!("INSERT INTO {table} VALUES (?1,?2,?3,?4,?5,?6)"),
                params![
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    format!("{prefix}/{}", r.get::<_, String>(3)?),
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?
                ],
            )?;
        }
    }
    let mut s=source.prepare("SELECT connection_id,socket,process_key,host_pid,pod_uid,pod_name,pod_namespace FROM control_socket_owners")?;
    let mut rows = s.query([])?;
    while let Some(r) = rows.next()? {
        tx.execute(
            "INSERT INTO control_socket_owners VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5};
    fn fixture(dir: &Path, node: &str) -> String {
        let mut db = Connection::open(dir.join("analysis.db")).unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5] {
            db.execute_batch(schema).unwrap();
        }
        db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES ('r','now','complete','boot','node'); INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES ('lime:primary','r','lime','memory','sha',0,'complete'); INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,confidence,basis_json) VALUES ('node','uid','client','demo','live','high','{}');").unwrap();
        let scope = CaptureScope {
            capture_id: "r".into(),
            node_name: node.into(),
            boot_id: "boot".into(),
        };
        let id = scope.connection_id(1, Some(2));
        let trace = ControlTrace {
            connections: vec![ControlConnection {
                id: id.clone(),
                scope,
                holders: vec![SocketHolder {
                    socket: 1,
                    process_key: "12:3".into(),
                    host_pid: 12,
                    pod_uid: Some("uid".into()),
                    fds: vec![4, 5],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            evidence: vec![ControlEvidenceChunk {
                id: format!("{id}:e0"),
                connection_id: id.clone(),
                spans: vec![SourceSpan {
                    bytes: vec![0, 1, 255, 0],
                    length: 4,
                    kind: "linear".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut details = JsonlPackWriter::create(dir, "records/details.jsonl").unwrap();
        let mut blobs = BinPackWriter::create(dir, "blobs/captured.bin").unwrap();
        let tx = db.transaction().unwrap();
        let sum = persist_control_trace(&tx, &trace, &mut details, &mut blobs).unwrap();
        assert_eq!(sum.records, 2);
        assert_eq!(sum.bytes, 4);
        tx.commit().unwrap();
        details.finish().unwrap();
        blobs.finish().unwrap();
        id
    }
    #[test]
    fn v5_connection_roundtrip_holder_pod_filter_shared_owner_not_duplicated() {
        let d = tempfile::tempdir().unwrap();
        let id = fixture(d.path(), "node");
        let r = AnalysisReader::open(d.path()).unwrap();
        let v = r
            .control_sockets(&QueryFilter {
                pod: Some("demo/client".into()),
                pid: Some(12),
                detail: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.connections.len(), 1);
        assert_eq!(v.connections[0].holders[0].fds, vec![4, 5]);
        assert_eq!(r.inspect(&id).unwrap()["holders"][0]["pod_name"], "client");
        assert_eq!(v.evidence[0].spans[0].blob.as_ref().unwrap().length, 4);
        assert_eq!(
            std::fs::read(d.path().join("blobs/captured.bin")).unwrap(),
            vec![0, 1, 255, 0]
        );
        assert!(r
            .control_sockets(&QueryFilter {
                pod: Some("other/client".into()),
                ..Default::default()
            })
            .unwrap()
            .connections
            .is_empty());
    }
    #[test]
    fn two_nodes_same_socket_addresses_blob_reference_scope_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("nodes/a");
        let b = d.path().join("nodes/b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let ia = fixture(&a, "a");
        let ib = fixture(&b, "b");
        assert_ne!(ia, ib);
        let mut db = Connection::open(d.path().join("analysis.db")).unwrap();
        db.execute_batch(SCHEMA_V5).unwrap();
        let tx = db.transaction().unwrap();
        for (p, prefix) in [(&a, "nodes/a"), (&b, "nodes/b")] {
            merge_control_tables(
                &tx,
                &Connection::open(p.join("analysis.db")).unwrap(),
                prefix,
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(db);
        let r = AnalysisReader::open(d.path()).unwrap();
        let v = r
            .control_sockets(&QueryFilter {
                all: true,
                detail: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.connections.len(), 2);
        for e in v.evidence {
            let blob = e.spans[0].blob.as_ref().unwrap();
            assert!(blob.file.starts_with("nodes/"));
            assert_eq!(
                std::fs::read(d.path().join(&blob.file)).unwrap(),
                vec![0, 1, 255, 0]
            );
            assert!(r.inspect(&e.id).unwrap()["spans"][0]["blob"]["file"]
                .as_str()
                .unwrap()
                .starts_with("nodes/"));
        }
    }
}
