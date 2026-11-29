//! Read original per-process observations in place, including results from older writers.
use super::{technique, AnalysisReader, AttackMapping, Check, MappingStatus, QueryFilter};
use crate::evidence::packs::Packs;
use crate::reader::{matches_pod_filter, DbCapabilities};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[path = "attack_auth.rs"]
mod auth;
#[path = "attack_exchange.rs"]
mod exchange;
#[path = "attack_processes.rs"]
mod processes;
struct Task<'a> {
    key: String,
    target: String,
    node: &'a str,
    boot: &'a str,
    run: &'a str,
    uid: Option<String>,
    cid: String,
    name: Option<String>,
    pid: i64,
    start: i64,
    core: String,
}
struct Observation {
    id: &'static str,
    english: &'static str,
    korean: &'static str,
    kind: &'static str,
    basis: Value,
    inputs: Value,
    refs: Vec<String>,
}
impl Observation {
    fn bind_task(&mut self, t: &Task) -> Check {
        self.basis["observed_behavior"] = self.korean.into();
        self.basis["pattern"] = self.kind.into();
        self.basis["process_key"] = t.key.clone().into();
        self.basis["core"] = t.core.clone().into();
        self.basis["pid"] = t.pid.into();
        self.basis["start_ticks"] = t.start.into();
        self.basis["pod_uid"] = t.uid.as_deref().map(Value::from).unwrap_or(Value::Null);
        if !t.cid.is_empty() && self.basis["container_id"].is_null() {
            self.basis["container_id"] = t.cid.clone().into();
        }
        super::formula::evaluate(
            self.id,
            self.kind,
            (self.kind, self.korean),
            &self.basis,
            &self.inputs,
        )
    }
}

impl AnalysisReader {
    /// These producers store their input in SQLite, including in stripped exports.
    /// Run the original collector and match its evidence IDs and basis to the archived row.
    pub fn replay_saved_local(
        &self,
        id: &str,
        node: &str,
        boot: &str,
        basis: &Value,
        refs: &[String],
    ) -> Result<Option<Check>> {
        use rusqlite::OptionalExtension;
        let pattern = basis["pattern"].as_str().context("Missing local pattern")?;
        if !matches!(
            pattern,
            "go_client_response"
                | "bound_token_cross_pod"
                | "unlinked_log_fd"
                | "unlinked_active_executable"
        ) {
            return Ok(None);
        }
        let Some((conn, caps)) = self.evidence_node(node, Some(boot))? else {
            return Ok(None);
        };
        let Some(run) = conn
            .query_row(
                "SELECT run_id FROM analysis_runs WHERE node_name=?1 AND boot_id=?2",
                params![node, boot],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        else {
            return Ok(None);
        };
        let key = basis["process_key"]
            .as_str()
            .context("Missing captured process")?;
        let t=conn.query_row("SELECT process_key,target_id,pod_uid,pod_name,host_pid,starttime_ticks,core_input_id,container_id FROM processes WHERE node_name=?1 AND (process_key=?2 OR process_key=?1||':'||?2)",params![node,key],|r|Ok(Task{
            key:r.get(0)?,target:r.get(1)?,uid:r.get::<_,Option<String>>(2)?.filter(|s|!s.is_empty()),name:r.get(3)?,pid:r.get(4)?,start:r.get(5)?,core:r.get(6)?,cid:r.get(7)?,node,boot,run:&run
        }))?;
        let mut observations = Vec::new();
        if matches!(pattern, "go_client_response" | "bound_token_cross_pod") {
            api(
                conn,
                &t,
                &api_events(self, &self.attack_boots()?)?,
                &mut observations,
            )?;
        } else {
            unlinked(conn, caps, &t, &mut observations)?;
        }
        for mut obs in observations {
            if obs.id != id || obs.kind != pattern {
                continue;
            }
            obs.refs.push(t.key.clone());
            let legacy_dup_unlinked = pattern == "unlinked_active_executable"
                && refs.len() == 3
                && obs.refs.len() == 2
                && refs[0] == obs.refs[0]
                && refs[1] == t.key
                && refs[2] == t.key;
            if obs.refs != refs && !legacy_dup_unlinked {
                continue;
            }
            let check = obs.bind_task(&t);
            if !self.sub_nodes.is_empty() {
                obs.basis["origin_capture_id"] = run.clone().into();
            }
            // Older exports omit fields added later (for example container_id). All
            // retained fields must agree with the row rebuilt from the original DB evidence.
            let agrees = basis
                .as_object()
                .is_some_and(|fields| fields.iter().all(|(k, v)| obs.basis.get(k) == Some(v)));
            if agrees {
                return Ok(Some(check));
            }
        }
        anyhow::bail!("Saved local observation differs from its database inputs: {id} / {pattern}")
    }
}
fn selected(want: Option<&str>, ids: &[&str]) -> bool {
    want.is_none_or(|id| ids.contains(&id))
}
type AuditEvents = BTreeMap<String, Option<(String, String, String, Value)>>;
fn api_events(reader: &AnalysisReader, boots: &BTreeMap<String, String>) -> Result<AuditEvents> {
    let mut events = AuditEvents::new();
    let mut q=reader.conn.prepare("SELECT chain_id,src_node,basis_json FROM cross_layer_chains WHERE chain_kind='k8s_resource_operation' AND json_type(basis_json,'$.bound_pod_uid')='text'")?;
    let mut rs = q.query([])?;
    while let Some(r) = rs.next()? {
        let Some(node) = r.get::<_, Option<String>>(1)? else {
            continue;
        };
        let Some(boot) = boots.get(&node) else {
            continue;
        };
        let b: Value = serde_json::from_str(r.get_ref(2)?.as_str()?)?;
        if b["source"]["type"] != "apiserver_audit"
            || !b["source"]["offset"].is_u64()
            || !b["source"]["file_id"].is_string()
            || b["effective_user"] != b["authenticated_user"]
        {
            continue;
        }
        let Some(id) = b["audit_id"]
            .as_str()
            .filter(|s| crate::attribution::audit_uuid(s))
        else {
            continue;
        };
        events
            .entry(id.into())
            .and_modify(|e| *e = None)
            .or_insert(Some((node, boot.clone(), r.get(0)?, b)));
    }
    Ok(events)
}
/// Evaluate both capture identity and process identity using independent database columns.
pub(super) fn captured_check(
    conn: &Connection,
    node: &str,
    boot: &str,
    key: &str,
) -> Result<Check> {
    use rusqlite::OptionalExtension;
    let db_boot = conn
        .query_row(
            "SELECT boot_id FROM analysis_runs WHERE node_name=?1 AND boot_id<>'' LIMIT 1",
            [node],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .or_else(|| {
            conn.query_row(
                "SELECT min(boot_id) FROM capture_nodes WHERE node_name=?1 GROUP BY node_name HAVING count(DISTINCT boot_id)=1 AND count(boot_id)=count(*) AND min(boot_id)<>''",
                [node],
                |r| r.get::<_, String>(0),
            )
            .ok()
        });
    let mut stmt=conn.prepare("SELECT p.target_id,p.pod_uid,p.cgroup_path,p.container_id,p.match_status,p.core_input_id,p.host_pid,p.starttime_ticks
        FROM processes p
        WHERE p.node_name=?1 AND (p.process_key=?2 OR p.process_key=?1||':'||?2)")?;
    let mut rows = stmt.query(params![node, key])?;
    let mut facts = Value::Null;
    let mut route = "pod_task";
    if let Some(r) = rows.next()? {
        let uid = r.get::<_, Option<String>>(1)?.filter(|s| !s.is_empty());
        let cg = r.get::<_, Option<String>>(2)?;
        if uid.is_none() {
            route = "container_task";
        }
        let mut target_id = r.get::<_, Option<String>>(0)?;
        let mut core_input_id = r.get::<_, Option<String>>(5)?;
        let node_prefix = format!("{node}:");
        if let Some(t) = target_id.as_deref() {
            if let Some(stripped) = t.strip_prefix(&node_prefix) {
                target_id = Some(stripped.to_owned());
            }
        }
        if let Some(c) = core_input_id.as_deref() {
            if let Some(stripped) = c.strip_prefix(&node_prefix) {
                if stripped.starts_with("core:") {
                    core_input_id = Some(stripped.to_owned());
                }
            }
        }
        facts = json!({"target_id":target_id,"task.pod_uid":uid,
            "cgroup_pod_uid":cg.as_deref().and_then(rrudrok_core::elf_core::extract_pod_uid_from_cgroup),
            "cgroup_container_id":cg.as_deref().and_then(rrudrok_kernel::processes::extract_container_id_from_cgroup),
            "container_id":r.get::<_,Option<String>>(3)?,"match_status":r.get::<_,String>(4)?,
            "core_input_id":core_input_id,"host_pid":r.get::<_,i64>(6)?,
            "starttime_ticks":r.get::<_,Option<i64>>(7)?,"boot_id":db_boot,"capture_boot":boot});
        ensure!(
            rows.next()?.is_none(),
            "Ambiguous process capture for {node} / {key}"
        );
    }
    Ok(super::formula::evaluate(
        "",
        route,
        ("captured_task", super::patterns::CAPTURED_TASK),
        &Value::Null,
        &facts,
    ))
}
fn read_node(
    conn: &Connection,
    caps: &DbCapabilities,
    dir: &Path,
    f: &QueryFilter,
    want: Option<&str>,
    ctx: (&str, &str, &str, &AuditEvents, Option<&exchange::Exchanges>),
    out: &mut Vec<AttackMapping>,
) -> Result<()> {
    let (node, boot, run, events, cluster_exchanges) = ctx;
    if f.node
        .as_ref()
        .is_some_and(|n| !node.to_lowercase().contains(&n.to_lowercase()))
        || !caps.has_col("processes", "node_name")
    {
        return Ok(());
    }
    let processes = if selected(want, processes::IDS) {
        Some(processes::load(conn, caps, dir, node, boot, run)?)
    } else {
        None
    };
    let local_exchanges = if cluster_exchanges.is_none()
        && selected(want, exchange::IDS)
        && caps.has_table("runtime_artifacts")
    {
        Some(exchange::Exchanges::load(conn, caps, dir, node)?)
    } else {
        None
    };
    let exchanges = cluster_exchanges.or(local_exchanges.as_ref());
    let mut q=conn.prepare("SELECT process_key,target_id,IFNULL(pod_uid,''),pod_name,pod_namespace,host_pid,starttime_ticks,core_input_id,cgroup_path,IFNULL(container_id,'')
        FROM processes WHERE node_name=?1 AND match_status='matched' AND (IFNULL(pod_uid,'')<>'' OR (target_id LIKE 'container:%' AND IFNULL(container_id,'')<>'')) AND host_pid>0 AND starttime_ticks>0
        AND container_id<>'' AND core_input_id='core:'||target_id ORDER BY process_key")?;
    let mut rs = q.query([node])?;
    while let Some(r) = rs.next()? {
        let uid_raw: String = r.get(2)?;
        let t = Task {
            key: r.get(0)?,
            target: r.get(1)?,
            uid: (!uid_raw.is_empty()).then_some(uid_raw),
            name: r.get(3)?,
            pid: r.get(5)?,
            start: r.get(6)?,
            core: r.get(7)?,
            cid: r.get(9)?,
            node,
            boot,
            run,
        };
        let ns: Option<String> = r.get(4)?;
        if f.pid.is_some_and(|pid| pid != t.pid)
            || f.target_id.as_ref().is_some_and(|id| id != &t.target)
            || f.pod.as_ref().is_some_and(|p| {
                t.uid.is_none()
                    || !matches_pod_filter(p, t.uid.as_deref(), t.name.as_deref(), ns.as_deref())
            })
        {
            continue;
        }
        let task_check = captured_check(conn, node, boot, &t.key)?;
        if !task_check.met {
            continue;
        }
        let mut found = Vec::new();
        if let Some(ps) = &processes {
            ps.observe(&t, &mut found);
        }
        if t.uid.is_some() {
            if let Some(ex) = &exchanges {
                ex.observe(&t, &mut found);
            }
        }
        if caps.has_table("runtime_objects")
            && caps.has_table("record_refs")
            && selected(want, auth::IDS)
        {
            read_objects(conn, caps, dir, &t, want, &mut found)?;
        }
        if t.uid.is_some()
            && selected(want, &["T1552"])
            && [
                "secret_sightings",
                "secret_lineage",
                "runtime_objects",
                "record_refs",
            ]
            .iter()
            .all(|s| caps.has_table(s))
        {
            error_disclosure(conn, dir, &t, &mut found)?;
        }
        if t.uid.is_some()
            && caps.has_table("api_usage_records")
            && selected(want, &["T1069", "T1613", "T1528", "T1550", "T1550.001"])
        {
            api(conn, &t, events, &mut found)?;
        }
        if (caps.has_table("vfs_residual_files") && caps.has_col("kernel_fds", "unlinked")
            || caps.has_table("kernel_code_anomalies"))
            && selected(want, &["T1070"])
        {
            unlinked(conn, caps, &t, &mut found)?;
        }
        if ["cross_layer_chains", "secret_sightings", "runtime_objects"]
            .iter()
            .all(|s| caps.has_table(s))
            && selected(want, &["T1552", "T1552.001"])
        {
            credential_files(conn, &t, &mut found)?;
        }
        if caps.has_table("cross_layer_chains") && selected(want, &["T1190", "T1496", "T1496.001"])
        {
            captured_operations(conn, &t, &mut found)?;
        }
        let mut seen = BTreeSet::new();
        for mut a in found {
            if !selected(want, &[a.id]) || !seen.insert((a.id, a.refs.clone(), a.basis.to_string()))
            {
                continue;
            }
            let pattern_check = a.bind_task(&t);
            if !pattern_check.met {
                continue;
            }
            a.refs.push(t.key.clone());
            out.push(AttackMapping{technique:technique(a.id).expect("registered technique"),status:MappingStatus::Observed,behavior:a.english.into(),
                limitation: if a.kind == "go_client_response" { "The client retained a completed response. Independent server confirmation and user intent are unknown." } else { "This evidence identifies the observed operation. It does not establish intent or identify a person." },run_id:run.into(),
                node:node.into(),boot_id:Some(boot.into()),pod_uid:t.uid.clone(),pod_name:t.name.clone(),built_image_used_by_pod:None,
                evidence_ids:a.refs,conditions:vec![task_check.clone(),pattern_check],basis:f.detail.then_some(a.basis)});
        }
    }
    Ok(())
}
pub(super) fn collect(
    reader: &AnalysisReader,
    f: &QueryFilter,
    want: Option<&str>,
    run: &str,
    boots: &BTreeMap<String, String>,
    out: &mut Vec<AttackMapping>,
) -> Result<()> {
    if !selected(want, processes::IDS)
        && !selected(want, auth::IDS)
        && !selected(want, exchange::IDS)
        && !selected(
            want,
            &[
                "T1069",
                "T1613",
                "T1070",
                "T1552",
                "T1552.001",
                "T1190",
                "T1496",
                "T1496.001",
            ],
        )
    {
        return Ok(());
    }
    let selected_target = reader.resolve_target_filter(f)?;
    let events = if selected(want, &["T1528", "T1550", "T1550.001", "T1613", "T1069"]) {
        api_events(reader, boots)?
    } else {
        AuditEvents::new()
    };
    if reader.sub_nodes.is_empty() {
        for (node, boot) in boots {
            read_node(
                &reader.conn,
                &reader.caps,
                &reader.out_dir,
                f,
                want,
                (node, boot, run, &events, None),
                out,
            )?;
        }
    } else {
        let cluster_exchanges = if selected(want, exchange::IDS) {
            let sources: Vec<_> = reader
                .sub_nodes
                .iter()
                .filter(|sub| {
                    boots.contains_key(&sub.node_name)
                        && reader
                            .sub_nodes
                            .iter()
                            .filter(|n| n.node_name == sub.node_name)
                            .count()
                            == 1
                        && sub.caps.has_table("runtime_artifacts")
                })
                .map(|sub| {
                    (
                        &sub.conn,
                        &sub.caps,
                        sub.dir.as_path(),
                        sub.node_name.as_str(),
                    )
                })
                .collect();
            if sources.is_empty() {
                None
            } else {
                Some(exchange::Exchanges::load_multi(&sources)?)
            }
        } else {
            None
        };
        for sub in &reader.sub_nodes {
            let Some(boot) = boots.get(&sub.node_name) else {
                continue;
            };
            if reader
                .sub_nodes
                .iter()
                .filter(|n| n.node_name == sub.node_name)
                .count()
                != 1
            {
                continue;
            }
            let mut sub_filter = f.clone();
            if let Some(target) = &selected_target {
                let Some((node_id, source_target)) = target.source_target() else {
                    continue;
                };
                if node_id != sub.node_id {
                    continue;
                }
                sub_filter.target_id = Some(source_target.to_owned());
            }
            let (sub_run, sub_boot): (String, Option<String>) = sub.conn.query_row(
                "SELECT run_id,boot_id FROM analysis_runs LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if sub_boot.as_deref() == Some(boot) {
                let first = out.len();
                read_node(
                    &sub.conn,
                    &sub.caps,
                    &sub.dir,
                    &sub_filter,
                    want,
                    (
                        &sub.node_name,
                        boot,
                        &sub_run,
                        &events,
                        cluster_exchanges.as_ref(),
                    ),
                    out,
                )?;
                for row in &mut out[first..] {
                    row.run_id = run.to_owned();
                    if let Some(b) = &mut row.basis {
                        b["origin_capture_id"] = sub_run.clone().into();
                    }
                }
            }
        }
    }
    Ok(())
}

fn read_objects(
    conn: &Connection,
    caps: &DbCapabilities,
    dir: &Path,
    t: &Task,
    want: Option<&str>,
    out: &mut Vec<Observation>,
) -> Result<()> {
    let mut s=conn.prepare("SELECT r.record_id,r.path,r.byte_offset,r.byte_length,o.type_name,hex(o.address)
        FROM runtime_objects o JOIN record_refs r ON r.record_id=o.record_id AND r.input_id=o.input_id AND r.target_id=o.target_id
        WHERE o.target_id=?1 AND o.input_id=?2 AND o.status='observed' AND o.object_kind='go_value' AND r.kind='go_object'
        ORDER BY r.path,r.byte_offset")?;
    let mut rows = s.query(params![t.target, t.core])?;
    let mut packs = Packs::new(conn, dir);
    while let Some(row) = rows.next()? {
        let mut v = packs.record(row.get_ref(1)?.as_str()?, row.get(2)?, row.get(3)?)?;
        let addr: String = row.get(5)?;
        let typ: String = row.get(4)?;
        let address = v["address"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok());
        if address.is_none()
            || address != u64::from_str_radix(&addr, 16).ok()
            || v["type_name"] != typ
        {
            continue;
        }
        let before = out.len();
        let mut module_record = None;
        if typ.trim_start_matches('*') == "contract.SessionDTO" {
            use rusqlite::OptionalExtension;
            if caps.has_table("process_sections") {
                let mut stmt=conn.prepare("SELECT r.record_id,r.path,r.byte_offset,r.byte_length FROM process_sections s JOIN record_refs r USING(record_id) WHERE s.process_key=?1 AND s.engine='kernel' AND r.kind='identity'")?;
                let mut rows = stmt.query([&t.key])?;
                while let Some(row) = rows.next()? {
                    let identity =
                        packs.record(row.get_ref(1)?.as_str()?, row.get(2)?, row.get(3)?)?;
                    if identity["process_key"] == t.key
                        && ["go_module_path", "go_main_module"].iter().any(|k| {
                            identity[*k].as_str().and_then(|s| s.split('\t').next())
                                == Some("github.com/mysteriumnetwork/node")
                        })
                    {
                        module_record = Some(row.get(0)?);
                        break;
                    }
                }
            }
            if module_record.is_none() && caps.has_table("goroutines") {
                module_record=conn.query_row("SELECT id FROM goroutines WHERE target_id=?1 AND top_func_name GLOB 'github.com/mysteriumnetwork/node/*' ORDER BY id LIMIT 1",[&t.target],|r|r.get::<_,i64>(0)).optional()?.map(|id|format!("goroutines:{id}"));
            }
            if module_record.is_some() {
                v["producer_module"] = "github.com/mysteriumnetwork/node".into();
            }
        }
        auth::observe(&v, row.get::<_, String>(0)?, want, out);
        if let Some(record) = module_record {
            for row in &mut out[before..] {
                row.refs.push(record.clone());
            }
        }
    }
    Ok(())
}

fn unlinked(
    conn: &Connection,
    caps: &DbCapabilities,
    t: &Task,
    out: &mut Vec<Observation>,
) -> Result<()> {
    if caps.has_table("vfs_residual_files") && caps.has_col("kernel_fds", "unlinked") {
        let mut s = conn.prepare(
            "SELECT f.fd,f.path,f.inode_address,f.inode_number,f.file_address,f.unlinked,f.process_key
        FROM kernel_fds f JOIN vfs_residual_files v ON v.node_name=?1 AND f.inode_address=v.inode_address
        AND (v.inode_number IS NULL OR f.inode_number=v.inode_number) AND f.path=v.path
        WHERE f.process_key=?2 AND f.host_pid=?3 AND f.unlinked=1 AND v.unlinked=1 AND (v.nlink=0 OR v.nlink IS NULL)
          AND f.inode_number<>'0' AND f.fd>=0
          AND (f.path LIKE '%.log' OR f.path LIKE '%.log.%' OR f.path LIKE '%.audit' OR f.path LIKE '/var/log/%' OR lower(f.path) LIKE '%history%')",
        )?;
        let mut rs = s.query(params![t.node, t.key, t.pid])?;
        while let Some(r) = rs.next()? {
            let path: String = r.get(1)?;
            let inode: String = r.get(2)?;
            let fd: i64 = r.get(0)?;
            out.push(Observation {
                id: "T1070",
                english: "A captured process retained an unlinked log or audit file.",
                korean: crate::attack::patterns::UNLINKED_LOG_FD,
                kind: "unlinked_log_fd",
                inputs:json!({"unlinked":r.get::<_,bool>(5)?,"fd_process_key":r.get::<_,String>(6)?}),basis: json!({"path":path,"fd":fd,"inode":inode,"inode_number":r.get::<_,String>(3)?,"file_address":r.get::<_,String>(4)?}),
                refs: vec![format!("{} fd {fd} inode {inode}", t.key)],
            });
        }
    }
    if caps.has_table("kernel_code_anomalies") {
        let mut s = conn.prepare(
            "SELECT DISTINCT a.id, COALESCE(NULLIF(a.backing_path,''), ''),a.kind,a.host_pid
             FROM kernel_code_anomalies a
             WHERE a.node_name=?1 AND a.process_key=?2 AND a.host_pid=?3
               AND IFNULL(a.pod_uid,'')=?4 AND a.kind='UNLINKED_EXEC_ACTIVE'",
        )?;
        let mut rs = s.query(params![
            t.node,
            t.key,
            t.pid,
            t.uid.as_deref().unwrap_or("")
        ])?;
        while let Some(r) = rs.next()? {
            let aid: i64 = r.get(0)?;
            let path: String = r.get(1)?;
            if path.is_empty() {
                continue;
            }
            out.push(Observation {
                id: "T1070",
                english:
                    "A captured process is executing from an unlinked or memfd executable image.",
                korean: crate::attack::patterns::UNLINKED_ACTIVE_EXECUTABLE,
                kind: "unlinked_active_executable",
                inputs:json!({"anomaly_kind":r.get::<_,String>(2)?,"anomaly_pid":r.get::<_,i64>(3)?}),basis: json!({"path":path,"anomaly_rowid":aid}),
                refs: vec![format!("kernel_code_anomalies:{aid}")],
            });
        }
    }
    Ok(())
}

fn api(
    conn: &Connection,
    t: &Task,
    events: &AuditEvents,
    out: &mut Vec<Observation>,
) -> Result<()> {
    use crate::api_usage::ApiRequestRecord;
    let Some(uid) = t.uid.as_deref() else {
        return Ok(());
    };
    let mut s=conn.prepare("SELECT id,payload FROM api_usage_records WHERE node_name=?1 AND boot_id=?2 AND capture_id=?3 AND kind='request' AND json_extract(payload,'$.holder.process_key')=?4")?;
    let mut rows = s.query(params![t.node, t.boot, t.run, t.key])?;
    while let Some(row) = rows.next()? {
        let q: ApiRequestRecord = serde_json::from_str(&row.get::<_, String>(1)?)?;
        let a = &q.artifact;
        let Some(r) = a.response.as_ref() else {
            continue;
        };
        let Some((req, res)) = a.request_address.zip(r.address) else {
            continue;
        };
        if req == 0
            || res == 0
            || req == res
            || a.source != "go_typed_request"
            || a.method != "GET"
            || r.status != 200
            || q.scope != q.holder.scope
            || q.scope.capture_id != t.run
            || q.scope.node_name != t.node
            || q.scope.boot_id != t.boot
            || q.holder.pod_uid.as_deref() != Some(uid)
            || q.holder.target_id.as_deref() != Some(&t.target)
            || q.holder.host_pid != t.pid
            || ![&a.evidence, &r.evidence].iter().all(|rs| {
                !rs.is_empty()
                    && rs
                        .iter()
                        .all(|i| i.input_id == t.core && i.address > 0 && i.length > 0)
            })
            || !r.evidence.iter().any(|i| i.kind == "go_http_status")
            || !r.evidence.iter().any(|i| i.kind == "go_typed_pointer")
        {
            continue;
        }
        let mut ids = r
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("audit-id"))
            .flat_map(|(_, v)| v);
        let Some(audit_id) = ids.next().filter(|id| crate::attribution::audit_uuid(id)) else {
            continue;
        };
        if ids.next().is_some() {
            continue;
        }
        // Accept kubernetes.default.svc* directly or any API endpoint corroborated by a matching server Audit-ID.
        let Some((host, path)) = a
            .url
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
        else {
            continue;
        };
        let host = host.strip_suffix(":443").unwrap_or(host);
        let standard_svc = host == "kubernetes.default.svc"
            || host
                .strip_prefix("kubernetes.default.svc.")
                .is_some_and(|suffix| {
                    !suffix.is_empty()
                        && suffix.split('.').all(|p| {
                            !p.is_empty()
                                && p.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'-')
                        })
                });
        let matched_audit = events.get(audit_id).and_then(Option::as_ref);
        if !standard_svc && matched_audit.is_none() {
            continue;
        }
        let Some(target) = rrudrok_core::api_usage::classify_target("GET", &a.url) else {
            continue;
        };
        let resource = target.resource.as_deref().unwrap_or("");
        let group = target.group.as_deref().unwrap_or("");
        let obj = json!({"namespace":target.namespace,"resource":resource,"name":target.name});
        if target.subresource.is_some()
            || target.version.as_deref() != Some("v1")
            || !crate::attribution::operation_path(
                &format!("/{path}"),
                group,
                "v1",
                &obj,
                &target.operation,
            )
        {
            continue;
        }
        let req_path = format!("/{}", path.split('?').next().unwrap_or(path));
        let audit_corroborated_for_task = matched_audit.filter(|(_, _, _, event)| {
            event["bound_pod_uid"].as_str() == Some(uid)
                && event["response_code"] == 200
                && event["verb"] == target.operation
                && event["resource"] == resource
                && event["request_path"] == req_path
        });
        if !standard_svc && audit_corroborated_for_task.is_none() {
            continue;
        }
        if let Some((server, server_boot, record, event)) = matched_audit {
            use rusqlite::OptionalExtension;
            let stored_id =
                crate::credentials::hash_id("api:stored-token", (&q.scope, &q.token_id));
            let token:Option<String>=conn.query_row("SELECT payload FROM api_usage_records WHERE id=?1 AND kind='token' AND node_name=?2 AND capture_id=?3 AND boot_id=?4",params![stored_id,t.node,t.run,t.boot],|row|row.get(0)).optional()?;
            if let Some(raw) = token {
                let token: crate::api_usage::ApiTokenRecord = serde_json::from_str(&raw)?;
                let subject = token.claims.subject.as_deref();
                let bound = token.claims.bound_pod_uid.as_deref();
                if let (Some(bound), Some(subject)) = (bound, subject) {
                    let matching_locations = token
                        .locations
                        .iter()
                        .filter(|l| {
                            l.scope == q.scope
                                && l.process_key == q.holder.process_key
                                && l.pod_uid.as_deref() == Some(uid)
                                && l.request_ids.contains(&q.id)
                        })
                        .count();
                    let inputs = json!({"audit_bound_pod":event["bound_pod_uid"],"authenticated_user":event["authenticated_user"],"server_audit_id":event["audit_id"],"response_status":r.status,"audit_status":event["response_code"],"audit_operation":event["verb"],"client_operation":target.operation,"audit_resource":event["resource"],"client_resource":resource,"audit_path":event["request_path"],"client_path":req_path,"token_id":token.id,"request_token_id":q.token_id,"token_id_suffix":token.id.strip_prefix("api:token:"),"fingerprint":token.fingerprint,"request_listed_in_token":token.request_ids.contains(&q.id),"matching_token_locations":matching_locations});
                    for id in ["T1528", "T1550", "T1550.001"] {
                        out.push(Observation{id,kind:"bound_token_cross_pod",english:"A captured client used another Pod's bound token in the request authenticated by the API server.",korean:crate::attack::patterns::BOUND_TOKEN_CROSS_POD,inputs:inputs.clone(),basis:json!({"bound_pod":bound,"service_account":subject,"audit_node":server,"audit_boot":server_boot,"url":a.url,"request_address":req,"response_address":res,"response_audit_id":audit_id,"source":event["source"]}),refs:vec![q.id.clone(),token.id.clone(),record.clone()]});
                    }
                }
            }
        }
        let is_discovery = matches!(
            (group, resource, target.operation.as_str()),
            ("", "pods", "list")
        ) || (audit_corroborated_for_task.is_some()
            && matches!(
                (group, resource, target.operation.as_str()),
                ("", "nodes" | "namespaces" | "services", "list")
                    | (
                        "apps",
                        "deployments" | "daemonsets" | "statefulsets",
                        "list"
                    )
            ));
        let (id, english, korean) = if is_discovery {
            (
                "T1613",
                "The captured Go client received HTTP 200 for a Kubernetes resource discovery list.",
                crate::attack::patterns::GO_CLIENT_RESPONSE_T1613,
            )
        } else if matches!(
            (group, resource, target.operation.as_str()),
            (
                "rbac.authorization.k8s.io",
                "roles" | "rolebindings" | "clusterroles" | "clusterrolebindings",
                "list" | "get"
            )
        ) {
            (
                "T1069",
                "The captured Go client received HTTP 200 for a role or binding query.",
                crate::attack::patterns::GO_CLIENT_RESPONSE_T1069,
            )
        } else {
            continue;
        };
        if id == "T1069"
            && audit_corroborated_for_task.is_some_and(|(_, _, _, event)| {
                event["authenticated_user"]
                    .as_str()
                    .is_some_and(super::operations::internal_rbac_reconciler)
            })
        {
            continue;
        }
        let mut refs = vec![row.get(0)?];
        let mut basis = json!({"url":a.url,"request_address":req,"response_address":res,"response_audit_id":audit_id,"response_status":r.status,
            "request_evidence":a.evidence,"response_evidence":r.evidence});
        if let Some((server, server_boot, record, event)) = audit_corroborated_for_task {
            refs.push(record.clone());
            basis["audit_node"] = json!(server);
            basis["audit_boot"] = json!(server_boot);
            basis["audit"] = event.clone();
        }
        out.push(Observation {
            id,
            english,
            korean,
            kind: "go_client_response",
            inputs:json!({"method":a.method,"group":group,"resource":resource,"operation":target.operation,"audit_matches_task":audit_corroborated_for_task.is_some(),"corroborated_actor":audit_corroborated_for_task.map(|(_,_,_,e)|&e["authenticated_user"])}),
            basis,
            refs,
        });
    }
    Ok(())
}

fn error_disclosure(
    conn: &Connection,
    dir: &Path,
    t: &Task,
    out: &mut Vec<Observation>,
) -> Result<()> {
    let Some(uid) = t.uid.as_deref() else {
        return Ok(());
    };
    // The value must have been copied into an error object. A normal environment variable on its own carries no finding.
    let mut stmt=conn.prepare("SELECT l.key_or_label,l.raw_value,r.record_id,r.path,r.byte_offset,r.byte_length,s.id,s.location_kind
        FROM secret_sightings s JOIN secret_lineage l USING(secret_id)
        JOIN secret_sightings h ON h.secret_id=s.secret_id AND h.node_name=s.node_name AND h.pod_uid=s.pod_uid AND h.host_pid=s.host_pid AND h.location_kind='go_runtime_object'
        JOIN runtime_objects o ON o.target_id=?1 AND o.input_id=?2 AND o.type_name='errors.errorString' AND o.status='observed' AND lower(substr(h.address_or_path,3))=lower(ltrim(hex(o.address),'0'))
        JOIN record_refs r ON r.record_id=o.record_id AND r.kind='go_object' AND r.input_id=o.input_id AND r.target_id=o.target_id
        WHERE s.node_name=?3 AND s.pod_uid=?4 AND s.host_pid=?5 AND s.location_kind='core_environ' AND s.address_or_path=l.key_or_label
        AND length(l.raw_value)>=8 AND l.jwt_service_account IS NULL ORDER BY r.record_id")?;
    let mut rows = stmt.query(params![t.target, t.core, t.node, uid, t.pid])?;
    let mut packs = Packs::new(conn, dir);
    while let Some(row) = rows.next()? {
        let label = row.get_ref(0)?.as_str()?;
        let raw = row.get_ref(1)?.as_str()?;
        if !label.split('_').any(|s| {
            ["password", "token", "secret", "passphrase"]
                .iter()
                .any(|w| s.eq_ignore_ascii_case(w))
        }) {
            continue;
        }
        let v = packs.record(row.get_ref(3)?.as_str()?, row.get(4)?, row.get(5)?)?;
        if v["type_name"] != "errors.errorString" || v["fields"]["s"] != format!("{label}={raw}") {
            continue;
        }
        out.push(Observation{id:"T1552",kind:"credential_in_error",english:"A Go error retained an entire plaintext credential from the process environment.",korean:crate::attack::patterns::CREDENTIAL_IN_ERROR,inputs:json!({"sighting_location":row.get::<_,String>(7)?,"error_matches_environment_entry":v["fields"]["s"]==format!("{label}={raw}"),"credential_length":raw.chars().count()}),basis:json!({"environment_key":label,"go_type":v["type_name"],"object_address":v["address"]}),refs:vec![row.get(2)?,format!("secret_sightings:{}",row.get::<_,i64>(6)?)]});
    }
    Ok(())
}
fn credential_files(conn: &Connection, t: &Task, out: &mut Vec<Observation>) -> Result<()> {
    let mut stmt=conn.prepare("SELECT chain_id,basis_json FROM cross_layer_chains WHERE src_node=?1 AND chain_kind='open_credential_file' AND json_extract(basis_json,'$.process_key')=?2")?;
    let mut rs = stmt.query(params![t.node, t.key])?;
    while let Some(r) = rs.next()? {
        let mut v: Value = serde_json::from_str(&r.get::<_, String>(1)?)?;
        let inputs = super::formula::task_scope(
            &v,
            t.boot,
            t.pid,
            &t.key,
            t.uid.as_deref(),
            &t.cid,
            &t.core,
        );
        if !super::formula::evaluate(
            "T1552",
            "open_credential_file",
            (
                "open_credential_file",
                super::patterns::OPEN_CREDENTIAL_FILE,
            ),
            &v,
            &inputs,
        )
        .met
        {
            continue;
        }
        let mut refs = vec![r.get(0)?];
        // A typed Go object provides a more precise origin than a matching byte range alone.
        let mut objects = conn.prepare(
            "SELECT DISTINCT o.type_name,o.record_id FROM secret_sightings s
            JOIN runtime_objects o ON o.target_id=?1 AND o.input_id=?2 AND o.status='observed'
            AND lower(ltrim(hex(o.address),'0'))=lower(substr(s.address_or_path,3))
            WHERE s.secret_id=?3 AND s.location_kind='go_runtime_object' AND s.node_name=?4
            AND ((?5<>'' AND s.pod_uid=?5) OR (?5='' AND IFNULL(s.pod_uid,'')=''))
            AND s.host_pid=?6 AND s.address_or_path=?7 LIMIT 2",
        )?;
        let mut object_rows = objects.query(params![
            t.target,
            t.core,
            v["credential_id"].as_str(),
            t.node,
            t.uid.as_deref().unwrap_or(""),
            t.pid,
            v["core_address"].as_str()
        ])?;
        if let Some(row) = object_rows.next()? {
            let typ: String = row.get(0)?;
            let id: String = row.get(1)?;
            if object_rows.next()?.is_none() {
                refs.push(id.clone());
                v["go_type"] = typ.into();
                v["go_object_record"] = id.into();
            }
        }
        for id in ["T1552", "T1552.001"] {
            out.push(Observation {
                id,
                english:
                    "The same credential was recovered from an open file and the process Core.",
                korean: crate::attack::patterns::OPEN_CREDENTIAL_FILE,
                kind: "open_credential_file",
                inputs: inputs.clone(),
                basis: v.clone(),
                refs: refs.clone(),
            });
        }
    }
    Ok(())
}

fn captured_operations(conn: &Connection, t: &Task, out: &mut Vec<Observation>) -> Result<()> {
    let mut s=conn.prepare("SELECT chain_id,chain_kind,basis_json FROM cross_layer_chains WHERE src_node=?1 AND chain_kind IN ('web_file_disclosure','accepted_mining_share') AND json_extract(basis_json,'$.process_key')=?2")?;
    let mut rows = s.query(params![t.node, t.key])?;
    while let Some(r) = rows.next()? {
        let b: Value = serde_json::from_str(r.get_ref(2)?.as_str()?)?;
        let kind_name = r.get_ref(1)?.as_str()?;
        if t.uid.is_none() && kind_name == "web_file_disclosure" {
            continue;
        }
        let inputs = super::formula::task_scope(
            &b,
            t.boot,
            t.pid,
            &t.key,
            t.uid.as_deref(),
            &t.cid,
            &t.core,
        );
        let (ids, kind, en, ko): (&[&'static str], _, _, _) = match kind_name {
            "web_file_disclosure" => (
                &["T1190"],
                "public_file_disclosure",
                "A public client received bytes matching a protected file held by the web server.",
                crate::attack::patterns::PUBLIC_FILE_DISCLOSURE,
            ),
            "accepted_mining_share" => (
                &["T1496", "T1496.001"],
                "accepted_mining_share",
                "A process submitted a share for a pool job and the pool accepted it.",
                crate::attack::patterns::ACCEPTED_MINING_SHARE,
            ),
            _ => continue,
        };
        for id in ids {
            if !super::formula::evaluate(id, kind, (kind, ko), &b, &inputs).met {
                continue;
            }
            out.push(Observation {
                id,
                kind,
                english: en,
                korean: ko,
                inputs: inputs.clone(),
                basis: b.clone(),
                refs: vec![r.get(0)?],
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn web_and_pool_records_require_the_captured_task_and_boot() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE cross_layer_chains(chain_id TEXT,chain_kind TEXT,src_node TEXT,basis_json TEXT)").unwrap();
        let t = Task {
            key: "42:8".into(),
            target: "42:8".into(),
            node: "node",
            boot: "boot",
            run: "capture",
            uid: Some("pod".into()),
            cid: "c".into(),
            name: None,
            pid: 42,
            start: 8,
            core: "core:42:8".into(),
        };
        let records = [
            (
                "web_file_disclosure",
                json!({"source":{"type":"modsecurity_transaction","offset":12},"status":200,"fd":4,
                "inode":"inode-a","sock_address":"sk","response_length":52}),
            ),
            (
                "accepted_mining_share",
                json!({"source":"kernel_socket_queues","fd":3,"sock_address":"sk","request_id":13,
                "job_skb":"announcement","submit_skb":"submission","reply_skb":"acceptance"}),
            ),
        ];
        for (name, mut b) in records {
            b["boot_id"] = "boot".into();
            b["pod_uid"] = "pod".into();
            b["pid"] = 42.into();
            b["process_key"] = "42:8".into();
            db.execute(
                "INSERT INTO cross_layer_chains VALUES (?1,?1,'node',?2)",
                params![name, b.to_string()],
            )
            .unwrap();
        }
        let mut found = vec![];
        captured_operations(&db, &t, &mut found).unwrap();
        assert_eq!(
            found.iter().map(|o| o.id).collect::<BTreeSet<_>>(),
            BTreeSet::from(["T1190", "T1496", "T1496.001"])
        );
        for change in ["'$.boot_id','older'", "'$.pod_uid','other'", "'$.pid',9"] {
            db.execute_batch("SAVEPOINT test").unwrap();
            db.execute(
                &format!("UPDATE cross_layer_chains SET basis_json=json_set(basis_json,{change})"),
                [],
            )
            .unwrap();
            let mut rejected = vec![];
            captured_operations(&db, &t, &mut rejected).unwrap();
            assert!(rejected.is_empty());
            db.execute_batch("ROLLBACK TO test; RELEASE test").unwrap();
        }
    }
}
