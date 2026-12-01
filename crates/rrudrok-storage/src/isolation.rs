//! Capture-scoped isolation observations. A retained FD is not proof of a successful operation.
use crate::{
    reader::{AnalysisReader, QueryFilter},
    writer::JsonlPackWriter,
};
use anyhow::Result;
use rrudrok_core::{control_socket::ControlTrace, isolation::*};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolationView {
    pub feature_status: String,
    pub reasons: Vec<String>,
    pub scopes: Vec<IsolationSnapshot>,
    pub tasks: Vec<TaskIsolationRecord>,
    pub summary: BTreeMap<String, String>,
    pub total_matched: usize,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostAccessView {
    pub feature_status: String,
    pub reasons: Vec<String>,
    pub scopes: Vec<IsolationSnapshot>,
    pub tasks: Vec<TaskIsolationRecord>,
    pub accesses: Vec<HostAccessRecord>,
    pub total_matched: usize,
}
const TABLES: [&str; 4] = [
    "isolation_scopes",
    "isolation_tasks",
    "isolation_mounts",
    "host_accesses",
];
const SHARED_EVIDENCE_FIELDS: [&str; 3] = ["container_path", "mount_flags", "superblock_flags"];

#[derive(Default)]
struct SharedEvidenceWriter {
    refs: HashMap<[u8; 32], String>,
    count: usize,
}

fn store<T: Serialize>(
    tx: &Transaction<'_>,
    pack: &mut JsonlPackWriter,
    identity: (&str, &str, &str),
    scope: &rrudrok_core::control_socket::CaptureScope,
    task: Option<&TaskIsolationRecord>,
    value: &T,
    shared: &mut SharedEvidenceWriter,
) -> Result<()> {
    let (table, id, scope_id) = identity;
    let mut json_val = serde_json::to_value(value)?;
    if matches!(table, "isolation_mounts" | "host_accesses") {
        if let Some(obj) = json_val.as_object_mut() {
            for field in SHARED_EVIDENCE_FIELDS {
                let Some(sub_val) = obj.get(field) else {
                    continue;
                };
                let encoded = serde_json::to_vec(sub_val)?;
                if encoded.len() <= 256 {
                    continue;
                }
                let digest: [u8; 32] = Sha256::digest(&encoded).into();
                let ref_id = if let Some(existing) = shared.refs.get(&digest) {
                    existing.clone()
                } else {
                    let rid = format!("iso:shared:{}", &hex::encode(digest)[..24]);
                    let (soff, slen, ssha) = pack.append_value(sub_val)?;
                    tx.execute(
                        "INSERT OR IGNORE INTO record_refs(record_id,kind,engine,input_id,path,byte_offset,byte_length,sha256,schema_version)
                         VALUES (?1,'isolation_shared_evidence','kernel','lime:primary','records/details.jsonl',?2,?3,?4,12)",
                        params![rid, soff, slen, ssha],
                    )?;
                    shared.count += 1;
                    shared.refs.insert(digest, rid.clone());
                    rid
                };
                obj.insert(field.to_string(), json!({"$shared_evidence_ref": ref_id}));
            }
        }
    }
    let (offset, len, sha) = pack.append_value(&json_val)?;
    tx.execute(&format!("INSERT INTO {table}(id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,container_id,detail_file,byte_offset,byte_length) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'records/details.jsonl',?14,?15)"),params![id,scope_id,scope.node_name,scope.capture_id,scope.boot_id,task.map(|t|&t.id),task.map(|t|&t.process_key),task.map(|t|t.host_tid),task.map(|t|t.host_tgid),task.and_then(|t|t.pod_uid.as_ref()),task.and_then(|t|t.pod_name.as_ref()),task.and_then(|t|t.namespace.as_ref()),task.and_then(|t|t.container_id.as_ref()),offset,len])?;
    tx.execute("INSERT INTO record_refs(record_id,kind,engine,input_id,path,byte_offset,byte_length,sha256,schema_version) VALUES (?1,?2,'kernel','lime:primary','records/details.jsonl',?3,?4,?5,6)",params![id,table,offset,len,sha])?;
    Ok(())
}

fn hydrate_isolation_value(
    conn: &Connection,
    packs: &mut crate::evidence::packs::Packs<'_>,
    cache: &mut HashMap<String, Value>,
    row_detail_file: &str,
    val: &mut Value,
) -> Result<()> {
    let Some(obj) = val.as_object_mut() else {
        return Ok(());
    };
    let node_slug = row_detail_file
        .strip_prefix("nodes/")
        .and_then(|rest| rest.split('/').next());
    for field in SHARED_EVIDENCE_FIELDS {
        let Some(ref_id) = obj
            .get(field)
            .and_then(|v| v.get("$shared_evidence_ref"))
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        let scoped_id = node_slug
            .map(|s| format!("{s}:{ref_id}"))
            .unwrap_or_else(|| ref_id.clone());
        let resolved = if let Some(hit) = cache.get(&scoped_id) {
            hit.clone()
        } else {
            let (p, o, l): (String, u64, u64) = conn.query_row(
                "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id IN (?1, ?2) LIMIT 1",
                params![ref_id, scoped_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let loaded = packs.record(&p, o, l)?;
            cache.insert(scoped_id, loaded.clone());
            loaded
        };
        obj.insert(field.to_string(), resolved);
    }
    Ok(())
}
/// Inventory enrichment and links only use existing identities in the same capture.
pub(crate) fn persist_isolation(
    tx: &Transaction<'_>,
    snapshot: &IsolationSnapshot,
    trace: &ControlTrace,
    pack: &mut JsonlPackWriter,
) -> Result<usize> {
    let mut shared = SharedEvidenceWriter::default();
    let scope_id = scoped_id("isolation:scope", &snapshot.scope, &());
    let mut tasks = snapshot.tasks.clone();
    tasks.sort_by(|a, b| {
        (
            a.host_tgid,
            a.host_tid,
            &a.process_key,
            a.task_address,
            &a.id,
        )
            .cmp(&(
                b.host_tgid,
                b.host_tid,
                &b.process_key,
                b.task_address,
                &b.id,
            ))
    });
    for task in &mut tasks {
        anyhow::ensure!(
            task.scope == snapshot.scope,
            "isolation task capture scope mismatch"
        );
        if let Some(uid) = &task.pod_uid {
            let mut stmt=tx.prepare("SELECT DISTINCT pod_name,pod_namespace FROM pod_inventory WHERE pod_uid=?1 AND node_name=?2 AND pod_name IS NOT NULL")?;
            let names = stmt
                .query_map(params![uid, task.scope.node_name], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if names.len() == 1 {
                task.pod_name = Some(names[0].0.clone());
                task.namespace = names[0].1.clone();
            }
        }
        store(
            tx,
            pack,
            ("isolation_tasks", &task.id, &scope_id),
            &task.scope,
            Some(task),
            task,
            &mut shared,
        )?;
    }
    let mut metadata = snapshot.clone();
    metadata.tasks.clear();
    metadata.mounts.clear();
    metadata.accesses.clear();
    store(
        tx,
        pack,
        ("isolation_scopes", &scope_id, &scope_id),
        &snapshot.scope,
        None,
        &metadata,
        &mut shared,
    )?;
    for (feature, status) in [
        ("share_host", &snapshot.feature_status),
        ("host_access", &snapshot.access_status),
    ] {
        tx.execute("INSERT INTO capabilities(engine,feature,target_id,status,completeness) VALUES ('kernel',?1,?2,?3,?4)",params![feature,scope_id,status,serde_json::to_string(&snapshot.diagnostics)?])?;
    }
    let mut mounts = snapshot.mounts.clone();
    mounts.sort_by(|a, b| {
        (a.namespace_address, a.mount_address, &a.id).cmp(&(
            b.namespace_address,
            b.mount_address,
            &b.id,
        ))
    });
    for mount in &mounts {
        anyhow::ensure!(
            mount.scope == snapshot.scope,
            "isolation mount capture scope mismatch"
        );
        store(
            tx,
            pack,
            ("isolation_mounts", &mount.id, &scope_id),
            &mount.scope,
            None,
            mount,
            &mut shared,
        )?;
    }
    let mut accesses = snapshot.accesses.clone();
    accesses.sort_by(|a, b| {
        (
            &a.resource_kind,
            a.fd,
            a.file,
            a.sk,
            a.inode,
            &a.task_id,
            &a.id,
        )
            .cmp(&(
                &b.resource_kind,
                b.fd,
                b.file,
                b.sk,
                b.inode,
                &b.task_id,
                &b.id,
            ))
    });
    for access in &accesses {
        anyhow::ensure!(
            access.scope == snapshot.scope,
            "host access capture scope mismatch"
        );
        let task = tasks.iter().find(|t| t.id == access.task_id);
        let mut access = access.clone();
        // Never trust imported string links: re-establish existing object/holder matches.
        access.control_connection_ids.clear();
        access.control_call_ids.clear();
        if let (Some(task), Some(fd), Some(sk)) = (task, access.fd, access.sk) {
            for c in &trace.connections {
                if c.scope == access.scope
                    && c.holders.iter().any(|h| {
                        h.process_key == task.process_key
                            && h.host_pid == task.host_tgid
                            && h.socket == sk
                            && h.fds.contains(&fd)
                    })
                {
                    access.control_connection_ids.push(c.id.clone());
                    access.control_call_ids.extend(
                        trace
                            .calls
                            .iter()
                            .filter(|call| call.connection_id == c.id)
                            .map(|call| call.id.clone()),
                    );
                }
            }
        }
        access.control_connection_ids.sort();
        access.control_connection_ids.dedup();
        access.control_call_ids.sort();
        access.control_call_ids.dedup();
        store(
            tx,
            pack,
            ("host_accesses", &access.id, &scope_id),
            &access.scope,
            task,
            &access,
            &mut shared,
        )?;
    }
    Ok(1 + tasks.len() + snapshot.mounts.len() + snapshot.accesses.len() + shared.count)
}
fn rows<T: DeserializeOwned>(
    reader: &AnalysisReader,
    table: &str,
    filter: &QueryFilter,
    pod: Option<&str>,
) -> Result<Vec<T>> {
    let task_table = table == "isolation_tasks" || table == "host_accesses";
    let sql = if task_table {
        format!("SELECT detail_file,byte_offset,byte_length FROM {table} WHERE (?1 IS NULL OR node_name=?1) AND (?2 IS NULL OR pod_uid=?2) AND (?3 IS NULL OR host_tid=?3 OR host_tgid=?3) ORDER BY id")
    } else {
        format!("SELECT detail_file,byte_offset,byte_length FROM {table} WHERE (?1 IS NULL OR node_name=?1) ORDER BY id")
    };
    let mut stmt = reader.conn.prepare(&sql)?;
    let decode = |r: &rusqlite::Row<'_>| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, u64>(1)?,
            r.get::<_, u64>(2)?,
        ))
    };
    let refs = if task_table {
        stmt.query_map(params![filter.node, pod, filter.pid], decode)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        stmt.query_map(params![filter.node], decode)?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut packs = crate::evidence::packs::Packs::new(&reader.conn, &reader.out_dir);
    let mut shared_cache: HashMap<String, Value> = HashMap::new();
    refs.into_iter()
        .map(|(path, offset, len)| {
            anyhow::ensure!(len <= 64 << 20, "isolation metadata record exceeds budget");
            let mut val = packs.record(&path, offset, len)?;
            hydrate_isolation_value(&reader.conn, &mut packs, &mut shared_cache, &path, &mut val)?;
            Ok(serde_json::from_value(val)?)
        })
        .collect()
}
fn status(scopes: &[IsolationSnapshot], access: bool) -> String {
    let statuses: Vec<_> = scopes
        .iter()
        .map(|s| {
            if access {
                s.access_status.as_str()
            } else {
                s.feature_status.as_str()
            }
        })
        .collect();
    if statuses.is_empty() {
        "unavailable"
    } else if statuses.iter().all(|s| *s == "available") {
        "available"
    } else if statuses.iter().all(|s| *s == "unavailable") {
        "unavailable"
    } else if statuses.iter().all(|s| *s == "not_analyzed") {
        "not_analyzed"
    } else {
        "partial"
    }
    .into()
}
impl AnalysisReader {
    fn isolation_pod_uid(&self, filter: &QueryFilter) -> Result<Option<String>> {
        let Some(pod) = &filter.pod else {
            return Ok(None);
        };
        let mut stmt=self.conn.prepare("SELECT DISTINCT pod_uid FROM isolation_tasks WHERE (?1 IS NULL OR node_name=?1) AND (pod_uid=?2 OR pod_name=?2 OR pod_namespace||'/'||pod_name=?2) UNION SELECT DISTINCT pod_uid FROM pod_inventory WHERE (?1 IS NULL OR node_name=?1) AND (pod_uid=?2 OR pod_name=?2 OR pod_namespace||'/'||pod_name=?2)")?;
        let uids = stmt
            .query_map(params![filter.node, pod], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        anyhow::ensure!(
            uids.len() <= 1,
            "Ambiguous Pod selector '{pod}'; use an exact Pod UID and --node"
        );
        Ok(Some(uids.into_iter().next().unwrap_or_else(|| pod.clone())))
    }
    fn no_matching_task_reasons(
        &self,
        filter: &QueryFilter,
        scopes: &[IsolationSnapshot],
    ) -> Result<Vec<String>> {
        let mut reasons = vec!["no_matching_retained_task".into()];
        if let Some(pid) = filter.pid {
            if !scopes.is_empty()
                && scopes.iter().all(|s| {
                    !s.requested_host_pids.is_empty() && !s.requested_host_pids.contains(&pid)
                })
            {
                reasons.push("outside_analyzed_selection".into());
            } else if scopes.iter().any(|s| s.requested_host_pids.contains(&pid)) {
                reasons.push("selected_task_not_recovered".into());
            } else {
                reasons.push("task_not_recovered_or_unknown".into());
            }
        } else {
            reasons.push("task_not_recovered_or_unknown".into());
        }
        if let Some(pod) = &filter.pod {
            let present: bool = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM pod_inventory WHERE (?1 IS NULL OR node_name=?1) AND (pod_uid=?2 OR pod_name=?2 OR pod_namespace||'/'||pod_name=?2))",
                params![filter.node,pod], |r| r.get(0))?;
            if !present {
                reasons.push("not_in_retained_inventory".into());
            }
        }
        Ok(reasons)
    }
    pub fn isolation(&self, filter: &QueryFilter) -> Result<IsolationView> {
        let target = self.resolve_target_filter(filter)?;
        if !self.caps.has_table("isolation_scopes") {
            return Ok(IsolationView {
                feature_status: "unavailable".into(),
                reasons: vec!["not_preserved".into()],
                ..Default::default()
            });
        }
        let pod = self.isolation_pod_uid(filter)?;
        let mut scopes: Vec<IsolationSnapshot> = rows(self, "isolation_scopes", filter, None)?;
        let mut tasks: Vec<TaskIsolationRecord> =
            rows(self, "isolation_tasks", filter, pod.as_deref())?;
        if let Some(target) = &target {
            tasks.retain(|t| target.matches_process(&t.scope, &t.process_key));
        }
        // Scope metadata covers the scan even when a selector matches no retained task.
        if !tasks.is_empty() {
            scopes.retain(|s| tasks.iter().any(|t| t.scope == s.scope));
        }
        let mut feature_status = status(&scopes, false);
        let mut reasons: Vec<String> = scopes.iter().flat_map(|s| s.diagnostics.clone()).collect();
        if scopes.is_empty() {
            reasons.push("not_preserved".into());
        }
        if tasks.is_empty() {
            reasons.extend(self.no_matching_task_reasons(filter, &scopes)?);
            if feature_status == "available" {
                feature_status = "partial".into();
            }
        }
        let mut summary = BTreeMap::new();
        let kinds: BTreeSet<_> = [
            "pid",
            "pid_for_children",
            "mount",
            "network",
            "ipc",
            "uts",
            "user",
        ]
        .into_iter()
        .map(String::from)
        .chain(
            scopes
                .iter()
                .flat_map(|s| s.host.namespaces.keys().cloned()),
        )
        .chain(
            tasks
                .iter()
                .flat_map(|t| t.comparisons.iter().map(|c| c.namespace.clone())),
        )
        .collect();
        for kind in kinds {
            let states: BTreeSet<_> = tasks
                .iter()
                .map(|t| {
                    t.comparisons
                        .iter()
                        .find(|c| c.namespace == kind)
                        .map(|c| c.state.as_str())
                        .unwrap_or("unknown")
                })
                .collect();
            summary.insert(
                kind,
                if states.len() > 1 {
                    "mixed"
                } else {
                    states.first().copied().unwrap_or("unknown")
                }
                .into(),
            );
        }
        let total_matched = tasks.len();
        tasks = tasks
            .into_iter()
            .skip(filter.offset)
            .take(filter.effective_limit())
            .collect();
        for s in &mut scopes {
            s.tasks.clear();
            s.accesses.clear();
        }
        reasons.sort();
        reasons.dedup();
        Ok(IsolationView {
            feature_status,
            reasons,
            scopes,
            tasks,
            summary,
            total_matched,
        })
    }
    pub fn host_access(&self, filter: &QueryFilter) -> Result<HostAccessView> {
        let mut isolation = self.isolation(&QueryFilter {
            offset: 0,
            all: true,
            ..filter.clone()
        })?;
        if !self.caps.has_table("host_accesses") {
            return Ok(HostAccessView {
                feature_status: "unavailable".into(),
                reasons: vec!["not_preserved".into()],
                ..Default::default()
            });
        }
        // Task IDs and capture scope are indexed metadata. Decode only the requested
        // page; a single capture can contain hundreds of MB of access details.
        let tasks: BTreeSet<_> = isolation
            .tasks
            .iter()
            .filter(|t| isolation.scopes.iter().any(|s| s.scope == t.scope))
            .map(|t| {
                (
                    t.id.as_str(),
                    t.scope.node_name.as_str(),
                    t.scope.capture_id.as_str(),
                    t.scope.boot_id.as_str(),
                )
            })
            .collect();
        let mut stmt = self.conn.prepare(
            "SELECT task_id,node_name,capture_id,boot_id,detail_file,byte_offset,byte_length
            FROM host_accesses WHERE task_id IS NOT NULL AND (?1 IS NULL OR node_name=?1)
            AND (?2 IS NULL OR host_tid=?2 OR host_tgid=?2) ORDER BY id",
        )?;
        let mut rows = stmt.query(params![filter.node, filter.pid])?;
        let mut packs = crate::evidence::packs::Packs::new(&self.conn, &self.out_dir);
        let mut shared_cache: HashMap<String, Value> = HashMap::new();
        let mut total_matched = 0;
        let mut accesses: Vec<HostAccessRecord> = Vec::new();
        while let Some(r) = rows.next()? {
            if !tasks.contains(&(
                r.get_ref(0)?.as_str()?,
                r.get_ref(1)?.as_str()?,
                r.get_ref(2)?.as_str()?,
                r.get_ref(3)?.as_str()?,
            )) {
                continue;
            }
            total_matched += 1;
            if total_matched <= filter.offset || accesses.len() >= filter.effective_limit() {
                continue;
            }
            let len: u64 = r.get(6)?;
            anyhow::ensure!(len <= 64 << 20, "isolation metadata record exceeds budget");
            let p = r.get_ref(4)?.as_str()?;
            let mut val = packs.record(p, r.get(5)?, len)?;
            hydrate_isolation_value(&self.conn, &mut packs, &mut shared_cache, p, &mut val)?;
            accesses.push(serde_json::from_value(val)?);
        }
        let task_ids: BTreeSet<_> = accesses.iter().map(|a| a.task_id.as_str()).collect();
        isolation.tasks.retain(|t| task_ids.contains(t.id.as_str()));
        let mut feature_status = status(&isolation.scopes, true);
        if isolation
            .reasons
            .iter()
            .any(|reason| reason == "no_matching_retained_task")
            && feature_status == "available"
        {
            feature_status = "partial".into();
        }
        Ok(HostAccessView {
            feature_status,
            reasons: isolation.reasons,
            scopes: isolation.scopes,
            tasks: isolation.tasks,
            accesses,
            total_matched,
        })
    }
    pub fn inspect_isolation(&self, id: &str) -> Result<Value> {
        for table in TABLES {
            if !self.caps.has_table(table) {
                continue;
            }
            let result = self
                .conn
                .query_row(
                    &format!("SELECT detail_file,byte_offset,byte_length FROM {table} WHERE id=?1"),
                    [id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, u64>(1)?,
                            r.get::<_, u64>(2)?,
                        ))
                    },
                )
                .optional()?;
            if let Some((p, o, l)) = result {
                let mut packs = crate::evidence::packs::Packs::new(&self.conn, &self.out_dir);
                let mut shared_cache: HashMap<String, Value> = HashMap::new();
                let mut val = packs.record(&p, o, l)?;
                hydrate_isolation_value(&self.conn, &mut packs, &mut shared_cache, &p, &mut val)?;
                return Ok(val);
            }
        }
        anyhow::bail!("No isolation record matching '{id}'")
    }
}
pub(crate) fn merge_isolation_tables(
    tx: &Transaction<'_>,
    source: &Connection,
    prefix: &str,
) -> Result<()> {
    for table in TABLES {
        if !crate::result_store::has_table(source, table) {
            continue;
        }
        let mut stmt=source.prepare(&format!("SELECT id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,container_id,detail_file,byte_offset,byte_length FROM {table}"))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            tx.execute(&format!("INSERT INTO {table} VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)"),params![r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<String>>(6)?,r.get::<_,Option<i64>>(7)?,r.get::<_,Option<i64>>(8)?,r.get::<_,Option<String>>(9)?,r.get::<_,Option<String>>(10)?,r.get::<_,Option<String>>(11)?,r.get::<_,Option<String>>(12)?,format!("{prefix}/{}",r.get::<_,String>(13)?),r.get::<_,i64>(14)?,r.get::<_,i64>(15)?])?;
        }
    }
    if crate::result_store::has_table(source, "record_refs") {
        let mut stmt=source.prepare("SELECT record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,sha256,source_file,source_pointer,schema_version FROM record_refs WHERE kind IN ('isolation_scopes','isolation_tasks','isolation_mounts','host_accesses','isolation_shared_evidence')")?;
        let mut rows = stmt.query([])?;
        let slug = prefix.strip_prefix("nodes/").unwrap_or(prefix);
        while let Some(r) = rows.next()? {
            tx.execute("INSERT INTO record_refs(record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,sha256,source_file,source_pointer,schema_version) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",params![r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?.map(|id|format!("{slug}:{id}")),format!("{prefix}/{}",r.get::<_,String>(5)?),r.get::<_,i64>(6)?,r.get::<_,i64>(7)?,r.get::<_,String>(8)?,r.get::<_,Option<String>>(9)?.map(|path|format!("{prefix}/{path}")),r.get::<_,Option<String>>(10)?,r.get::<_,i64>(11)?])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6};
    use rrudrok_core::control_socket::*;
    use std::path::Path;
    fn fixture(dir: &Path, node: &str, capture: &str) -> String {
        let mut db = Connection::open(dir.join("analysis.db")).unwrap();
        for schema in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6] {
            db.execute_batch(schema).unwrap();
        }
        db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES ('r','now','complete','boot','node'); INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES ('lime:primary','r','lime','memory','sha',0,'complete');").unwrap();
        db.execute("INSERT INTO pod_inventory(node_name,pod_uid,pod_name,pod_namespace,state,confidence,basis_json) VALUES (?1,'uid','app','demo','live','high','{}')",[node]).unwrap();
        let scope = CaptureScope {
            node_name: node.into(),
            capture_id: capture.into(),
            boot_id: "boot".into(),
        };
        let task = TaskIsolationRecord {
            id: task_id(&scope, 0x1000, 12, Some(3)),
            scope: scope.clone(),
            host_tid: 12,
            host_tgid: 12,
            process_key: "12:3".into(),
            pod_uid: Some("uid".into()),
            comparisons: vec![NamespaceComparison {
                namespace: "net".into(),
                state: "host_shared".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut other = task.clone();
        other.id = task_id(&scope, 0x1100, 13, Some(3));
        other.host_tid = 13;
        other.comparisons[0].state = "distinct".into();
        let access_id = scoped_id("host-access", &scope, &(12, 4));
        let access = HostAccessRecord {
            id: access_id.clone(),
            scope: scope.clone(),
            task_id: task.id.clone(),
            fd: Some(4),
            sk: Some(0x2000),
            resource_kind: "fd_held".into(),
            fd_flags: Observed::observed(0),
            control_connection_ids: vec!["forged".into()],
            ..Default::default()
        };
        let connection = ControlConnection {
            id: scope.connection_id(0x2000, None),
            scope: scope.clone(),
            status: "partial".into(),
            holders: vec![SocketHolder {
                socket: 0x2000,
                host_pid: 12,
                process_key: "12:3".into(),
                fds: vec![4],
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut decoy = connection.clone();
        decoy.id = "decoy-wrong-capture".into();
        decoy.scope.capture_id = "other".into();
        let mut wrongfd = connection.clone();
        wrongfd.id = "decoy-wrong-fd".into();
        wrongfd.holders[0].fds = vec![5];
        let mut wrongpid = connection.clone();
        wrongpid.id = "decoy-wrong-pid".into();
        wrongpid.holders[0].host_pid = 99;
        let trace = ControlTrace {
            scope: scope.clone(),
            connections: vec![connection.clone(), decoy, wrongfd, wrongpid],
            calls: vec![ControlCall {
                id: "call:exit7".into(),
                connection_id: connection.id.clone(),
                grpc_status: Some(0),
                exit_code: Some(7),
                status: "command_failed".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let snapshot = IsolationSnapshot {
            scope,
            tasks: vec![task, other],
            accesses: vec![access],
            feature_status: "partial".into(),
            access_status: "partial".into(),
            diagnostics: vec!["task_scan_budget".into()],
            ..Default::default()
        };
        let mut pack = JsonlPackWriter::create(dir, "records/details.jsonl").unwrap();
        let mut blobs = crate::writer::BinPackWriter::create(dir, "blobs/captured.bin").unwrap();
        let tx = db.transaction().unwrap();
        crate::control_socket::persist_control_trace(&tx, &trace, &mut pack, &mut blobs).unwrap();
        persist_isolation(&tx, &snapshot, &trace, &mut pack).unwrap();
        tx.commit().unwrap();
        pack.finish().unwrap();
        blobs.finish().unwrap();
        access_id
    }
    #[test]
    fn holder_links_match_scope_process_pid_fd_socket_and_keep_inventory_and_mixed_state() {
        let d = tempfile::tempdir().unwrap();
        let id = fixture(d.path(), "node", "r");
        let r = AnalysisReader::open(d.path()).unwrap();
        let v = r
            .isolation(&QueryFilter {
                pod: Some("demo/app".into()),
                all: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.tasks.len(), 2);
        assert_eq!(v.summary["net"], "mixed");
        assert_eq!(v.tasks[0].pod_name.as_deref(), Some("app"));
        let a = r.inspect_isolation(&id).unwrap();
        assert_eq!(a["control_connection_ids"].as_array().unwrap().len(), 1);
        assert_eq!(a["control_call_ids"], serde_json::json!(["call:exit7"]));
        assert_eq!(a["fd_flags"]["value"], 0);
        let call = r.inspect_control("call:exit7").unwrap();
        assert_eq!(call["grpc_status"], 0);
        assert_eq!(call["exit_code"], 7);
        assert_eq!(call["status"], "command_failed");
        assert!(a.get("success").is_none());
        let db = Connection::open(d.path().join("analysis.db")).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM record_refs WHERE schema_version=6",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            4
        );
    }
    #[test]
    fn cluster_merge_keeps_captures_distinct_and_prefixes_record_refs() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("nodes/a");
        let b = d.path().join("nodes/b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let ia = fixture(&a, "a", "capture-a");
        let ib = fixture(&b, "b", "capture-b");
        assert_ne!(ia, ib);
        let mut db = Connection::open(d.path().join("analysis.db")).unwrap();
        for s in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6] {
            db.execute_batch(s).unwrap();
        }
        db.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES ('cluster','now','complete','multi','cluster'); INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES ('a:lime:primary','cluster','lime','memory','sha',0,'complete'),('b:lime:primary','cluster','lime','memory','sha',0,'complete');").unwrap();
        let tx = db.transaction().unwrap();
        for (p, prefix) in [(&a, "nodes/a"), (&b, "nodes/b")] {
            merge_isolation_tables(
                &tx,
                &Connection::open(p.join("analysis.db")).unwrap(),
                prefix,
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let r = AnalysisReader::open(d.path()).unwrap();
        let v = r
            .host_access(&QueryFilter {
                all: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.accesses.len(), 2);
        let v = r
            .host_access(&QueryFilter {
                node: Some("a".into()),
                limit: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(v.accesses.len(), 1);
        assert_eq!(v.accesses[0].scope.node_name, "a");
        assert_eq!(v.scopes.len(), 1);
        let path: String = db
            .query_row(
                "SELECT path FROM record_refs WHERE record_id=?1",
                [ia],
                |r| r.get(0),
            )
            .unwrap();
        assert!(path.starts_with("nodes/a/"));
    }
    #[test]
    fn duplicate_pod_names_require_uid_and_task_pagination_keeps_full_summary() {
        use std::io::Write;
        let d = tempfile::tempdir().unwrap();
        fixture(d.path(), "node", "r");
        let reader = AnalysisReader::open(d.path()).unwrap();
        let page = reader
            .isolation(&QueryFilter {
                limit: 1,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.tasks.len(), 1);
        assert_eq!(page.total_matched, 2);
        assert_eq!(page.summary["net"], "mixed");
        let mut task = page.tasks[0].clone();
        task.id = "isolation:task:replacement".into();
        task.pod_uid = Some("new-uid".into());
        let bytes = serde_json::to_vec(&task).unwrap();
        let path = d.path().join("records/details.jsonl");
        let offset = std::fs::metadata(&path).unwrap().len();
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(&bytes).unwrap();
        file.write_all(b"\n").unwrap();
        drop(file);
        let db = Connection::open(d.path().join("analysis.db")).unwrap();
        db.execute("INSERT INTO isolation_tasks(id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,detail_file,byte_offset,byte_length) SELECT ?1,scope_id,node_name,capture_id,boot_id,?1,process_key,host_tid,host_tgid,'new-uid',pod_name,pod_namespace,detail_file,?2,?3 FROM isolation_tasks LIMIT 1",params![task.id,offset,bytes.len() as u64]).unwrap();
        assert!(reader
            .isolation(&QueryFilter {
                pod: Some("demo/app".into()),
                ..Default::default()
            })
            .unwrap_err()
            .to_string()
            .contains("Ambiguous"));
        let exact = reader
            .isolation(&QueryFilter {
                pod: Some("new-uid".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(exact.total_matched, 1);
        assert_eq!(exact.tasks[0].pod_uid.as_deref(), Some("new-uid"));
    }
    fn available_filtered_fixture(dir: &Path) -> AnalysisReader {
        use std::io::Write;
        fixture(dir, "node", "r");
        let reader = AnalysisReader::open(dir).unwrap();
        let scope = reader
            .isolation(&QueryFilter::default())
            .unwrap()
            .scopes
            .remove(0);
        let mut metadata = serde_json::to_value(scope).unwrap();
        metadata["requested_host_pids"] = serde_json::json!([12, 99]);
        metadata["feature_status"] = "available".into();
        metadata["access_status"] = "available".into();
        metadata["diagnostics"] = serde_json::json!([]);
        let bytes = serde_json::to_vec(&metadata).unwrap();
        let path = dir.join("records/details.jsonl");
        let offset = std::fs::metadata(&path).unwrap().len();
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        f.write_all(&bytes).unwrap();
        f.write_all(b"\n").unwrap();
        drop(f);
        let db = Connection::open(dir.join("analysis.db")).unwrap();
        db.execute(
            "UPDATE isolation_scopes SET byte_offset=?1,byte_length=?2",
            params![offset, bytes.len() as u64],
        )
        .unwrap();
        reader
    }
    #[test]
    fn negative_pid_queries_distinguish_outside_selection_and_unrecovered_target() {
        let d = tempfile::tempdir().unwrap();
        let r = available_filtered_fixture(d.path());
        for (pid, reason) in [
            (999999, "outside_analyzed_selection"),
            (99, "selected_task_not_recovered"),
        ] {
            let f = QueryFilter {
                pid: Some(pid),
                ..Default::default()
            };
            let v = r.isolation(&f).unwrap();
            assert_eq!(v.total_matched, 0);
            assert_eq!(v.feature_status, "partial");
            assert!(v.reasons.contains(&"no_matching_retained_task".into()));
            assert!(v.reasons.contains(&reason.into()), "{:?}", v.reasons);
            assert_eq!(v.scopes[0].feature_status, "available");
            assert_eq!(
                serde_json::to_value(&v.scopes[0]).unwrap()["requested_host_pids"],
                serde_json::json!([12, 99])
            );
            let a = r.host_access(&f).unwrap();
            assert_eq!(a.feature_status, "partial");
            assert!(a.reasons.contains(&reason.into()));
            assert_eq!(a.scopes[0].access_status, "available");
        }
        assert_eq!(
            r.isolation(&QueryFilter {
                pid: Some(12),
                ..Default::default()
            })
            .unwrap()
            .feature_status,
            "available"
        );
    }
    #[test]
    fn missing_pod_query_reports_retained_inventory_absence() {
        let d = tempfile::tempdir().unwrap();
        let r = available_filtered_fixture(d.path());
        let f = QueryFilter {
            pod: Some("demo/missing".into()),
            ..Default::default()
        };
        let v = r.isolation(&f).unwrap();
        assert_eq!(v.total_matched, 0);
        assert_eq!(v.feature_status, "partial");
        assert!(v.reasons.contains(&"not_in_retained_inventory".into()));
        assert!(r
            .host_access(&f)
            .unwrap()
            .reasons
            .contains(&"not_in_retained_inventory".into()));
    }
}
