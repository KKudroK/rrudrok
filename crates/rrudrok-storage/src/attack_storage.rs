//! Persist one analysis-time evaluation; reporting never opens an evidence pack.
use super::{
    chains_from_records, validate_image_digest, AttackBehaviorChain, AttackMapping, MappingStatus,
    SUPPORTED,
};
use crate::{reader::matches_pod_filter, AnalysisReader, QueryFilter};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{from_str, to_string, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

// The published Rust API exposes rule labels as static strings. Only the fixed
// vocabulary is interned. Captured values, operands and behavior text remain owned
// by each result. Bound both the size and count when reading an unfamiliar archive.
pub type RuleLabel = &'static str;
pub(super) fn read_label<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<RuleLabel, D::Error> {
    use serde::{de::Error, Deserialize};
    use std::{
        collections::HashSet,
        sync::{Mutex, OnceLock},
    };
    #[derive(Default)]
    struct Labels {
        words: HashSet<RuleLabel>,
        bytes: usize,
    }
    static LABELS: OnceLock<Mutex<Labels>> = OnceLock::new();
    let text = String::deserialize(input)?;
    let mut labels = LABELS
        .get_or_init(Default::default)
        .lock()
        .map_err(D::Error::custom)?;
    if let Some(&word) = labels.words.get(text.as_str()) {
        return Ok(word);
    }
    if text.len() > 8192
        || labels.words.len() >= 16384
        || labels.bytes + text.len() > 4 * 1024 * 1024
    {
        return Err(D::Error::custom(
            "ATT&CK rule vocabulary exceeds its supported size",
        ));
    }
    labels.bytes += text.len();
    let word: RuleLabel = Box::leak(text.into_boxed_str());
    labels.words.insert(word);
    Ok(word)
}

fn full_scope() -> QueryFilter {
    QueryFilter {
        all: true,
        detail: true,
        ..Default::default()
    }
}

/// Final analysis step. Call after the evidence and workload views have been committed.
pub fn materialize_attack_results(
    dir: &Path,
    db: &mut Connection,
    indicators: &[String],
) -> Result<()> {
    let images: BTreeSet<_> = indicators.iter().collect();
    ensure!(
        images.iter().all(|s| validate_image_digest(s).is_some()),
        "Invalid malicious image digest"
    );
    db.execute("INSERT INTO attack_evaluations(analysis_run_id,catalog_version,rule_set_sha256,malicious_image_digests_json,evaluation_status)
        SELECT run_id,'v20',?1,?2,'building' FROM analysis_runs",params![env!("RRUDROK_ATTACK_RULE_SHA256"),to_string(&images)?])?;
    let result = (|| -> Result<()> {
        let reader = AnalysisReader::open_catalog(dir, false)?;
        let expected: i64 = db.query_row(
            "SELECT count(*) FROM capture_nodes WHERE coalesce(sub_output_dir,'')<>''",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            expected == reader.sub_nodes.len() as i64,
            "Cannot evaluate ATT&CK with missing node catalogs"
        );
        let rows = reader.evaluate_attack_mappings(&full_scope(), None, indicators, true)?;
        let chains = chains_from_records(&reader, &rows)?;
        drop(reader);
        let tx = db.transaction()?;
        for technique in SUPPORTED {
            tx.execute(
                "INSERT INTO attack_techniques VALUES(?,?,?,?)",
                params![
                    technique.id,
                    technique.name,
                    technique.definition_version,
                    technique.url
                ],
            )?;
        }
        let mut stage_ids = BTreeMap::new();
        for finding in &rows {
            let id = store_finding(&tx, finding)?;
            if finding.status == MappingStatus::Observed {
                stage_ids
                    .entry((
                        &finding.node,
                        finding.technique.id,
                        &finding.evidence_ids,
                        &finding.behavior,
                    ))
                    .or_insert(id);
            }
        }
        for (index, chain) in chains.iter().enumerate() {
            let run = &chain.stages.first().context("Empty ATT&CK chain")?.run_id;
            tx.execute(
                "INSERT INTO attack_behavior_chains VALUES(?,?,?,?,?,?,?,?,?,?)",
                params![
                    index,
                    chain.chain_id,
                    run,
                    to_string(&chain.nodes)?,
                    to_string(&chain.pod_uids)?,
                    to_string(&chain.tactics)?,
                    to_string(&chain.technique_ids)?,
                    chain.order_status,
                    chain.limitation,
                    to_string(&chain.pivots)?
                ],
            )?;
            for step in &chain.stages {
                let finding = stage_ids
                    .get(&(
                        &step.node,
                        step.technique_id.as_str(),
                        &step.evidence_ids,
                        &step.behavior,
                    ))
                    .context("Chain stage has no saved finding")?;
                tx.execute(
                    "INSERT INTO attack_chain_stages VALUES(?,?,?,?)",
                    params![chain.chain_id, step.step_index, finding, to_string(step)?],
                )?;
            }
        }
        tx.execute(
            "UPDATE attack_evaluations SET evaluation_status='complete'",
            [],
        )?;
        tx.execute_batch("INSERT OR REPLACE INTO storage_state(key,value) VALUES ('view_state','complete'),('catalog_complete','1')")?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(error) = &result {
        db.execute(
            "UPDATE attack_evaluations SET evaluation_status='failed',failure_reason=?",
            [format!("{error:#}")],
        )?;
    }
    result.context("Persist ATT&CK evaluation")
}

fn store_finding(tx: &Transaction<'_>, m: &AttackMapping) -> Result<i64> {
    let basis = m.basis.as_ref().unwrap_or(&Value::Null);
    let key = basis["process_key"].as_str().or_else(|| {
        basis
            .pointer("/workload_task/process_key")
            .and_then(Value::as_str)
    });
    let process:Option<(i64,Option<String>,Option<String>)>=tx.query_row(
        "SELECT p.host_pid,p.target_id,p.pod_namespace FROM processes p WHERE p.node_name=?1
         AND (p.process_key=?2 OR p.process_key=(SELECT node_id FROM capture_nodes WHERE node_name=?1)||':'||?2)
         AND p.match_status='matched' AND (?3 IS NULL OR p.pod_uid=?3)",
        params![m.node,key,m.pod_uid],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let pid = process
        .as_ref()
        .map(|p| p.0)
        .or_else(|| m.pod_uid.as_ref().and_then(|_| basis["pid"].as_i64()));
    let target = process.as_ref().and_then(|p| p.1.as_deref());
    let ns = process
        .as_ref()
        .and_then(|p| p.2.as_deref())
        .or_else(|| basis["namespace"].as_str());
    let source_chain:Option<String>=tx.query_row("SELECT chain_id FROM cross_layer_chains WHERE chain_id=?1
        AND chain_kind IN ('k8s_pod_created','host_image_build_chain','host_cron_chain','k8s_controller_chain','go_k8s_pod_list')",
        [m.evidence_ids.first()],|r|r.get(0)).optional()?;
    let verdict = match m.status {
        MappingStatus::Observed => "observed",
        MappingStatus::InsufficientEvidence => "insufficient_evidence",
    };
    let id:i64=tx.query_row("INSERT INTO attack_findings(analysis_run_id,technique_id,verdict,node_name,boot_id,pod_uid,pod_name,pod_namespace,host_pid,target_id,
        behavior,interpretation_limit,built_image_used_by_pod,evidence_basis_json,source_chain_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING finding_id",
        params![m.run_id,m.technique.id,verdict,m.node,m.boot_id,m.pod_uid,m.pod_name,ns,pid,target,m.behavior,m.limitation,m.built_image_used_by_pod,m.basis.as_ref().map(to_string).transpose()?,source_chain],|r|r.get(0))?;
    for (i, e) in m.evidence_ids.iter().enumerate() {
        tx.execute(
            "INSERT INTO attack_finding_evidence VALUES(?,?,?)",
            params![id, i, e],
        )?;
    }
    for (i, c) in m.conditions.iter().enumerate() {
        let origin = match c.evaluation.origin {
            super::EvaluationOrigin::Evaluated => "evaluated",
            super::EvaluationOrigin::Archived => "archived",
        };
        tx.execute(
            "INSERT INTO attack_condition_checks VALUES(?,?,?,?,?,?,?,?)",
            params![
                id,
                i,
                c.condition,
                c.label,
                c.met,
                c.evaluation.rule,
                origin,
                to_string(&c.evaluation.operands)?
            ],
        )?;
    }
    Ok(id)
}

fn check_evaluation(db: &Connection, images: &[String]) -> Result<()> {
    ensure!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? < 11,
        "Schema v11 does not include MITRE mapping"
    );
    let (state, reason, recorded):(String,Option<String>,String)=db.query_row(
        "SELECT evaluation_status,failure_reason,malicious_image_digests_json FROM attack_evaluations",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).context("Missing ATT&CK evaluation")?;
    ensure!(
        state == "complete",
        "ATT&CK evaluation is {state}: {}",
        reason.as_deref().unwrap_or("publication incomplete")
    );
    if !images.is_empty() {
        ensure!(from_str::<BTreeSet<String>>(&recorded)?==images.iter().cloned().collect(),
          "These image digests differ from the saved evaluation. Run analyze or replay with --malicious-image in a new output directory.");
    }
    Ok(())
}

fn finding_ids(
    reader: &AnalysisReader,
    f: &QueryFilter,
    technique: Option<&str>,
) -> Result<Vec<i64>> {
    let technique = technique.map(str::to_ascii_uppercase);
    if let Some(t) = &technique {
        let known: bool = reader.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM attack_techniques WHERE technique_id=?)",
            [t],
            |r| r.get(0),
        )?;
        ensure!(known, "Unknown technique {t}.");
    }
    let target = reader.resolve_target_filter(f)?;
    let scoped = f.pod.is_some() || f.pid.is_some() || target.is_some();
    let chain_ids = if scoped {
        let scope = QueryFilter {
            all: true,
            detail: false,
            offset: 0,
            node: None,
            query: None,
            ..f.clone()
        };
        reader
            .chains_by_stored_kind(
                &scope,
                &[
                    "k8s_pod_created",
                    "host_image_build_chain",
                    "host_cron_chain",
                    "k8s_controller_chain",
                    "go_k8s_pod_list",
                ],
            )?
            .into_iter()
            .map(|c| c.chain_id)
            .collect::<BTreeSet<_>>()
    } else {
        BTreeSet::new()
    };
    let mut stmt=reader.conn.prepare("SELECT finding_id,node_name,pod_uid,pod_name,pod_namespace,target_id,source_chain_id FROM attack_findings
      WHERE (?1 IS NULL OR technique_id=?1) AND (verdict='observed' OR ?2)
      AND (?3 IS NULL OR instr(lower(node_name),lower(?3))>0) AND (?4 IS NULL OR host_pid=?4 OR source_chain_id IS NOT NULL) ORDER BY finding_id")?;
    let mut rows = stmt.query(params![
        technique,
        technique.is_some() && f.detail,
        f.node,
        f.pid
    ])?;
    let mut ids = Vec::new();
    while let Some(r) = rows.next()? {
        let val = |idx| r.get::<_, Option<String>>(idx);
        if scoped {
            if let Some(chain) = val(6)? {
                if chain_ids.contains(&chain) && (f.pod.is_none() || val(2)?.is_some()) {
                    ids.push(r.get(0)?);
                }
                continue;
            }
        }
        if let Some(p) = &f.pod {
            let uid = val(2)?;
            if uid.is_none()
                || !matches_pod_filter(p, uid.as_deref(), val(3)?.as_deref(), val(4)?.as_deref())
            {
                continue;
            }
        }
        if let Some(t) = &target {
            if !t.matches_target(&r.get::<_, String>(1)?, val(5)?.as_deref()) {
                continue;
            }
        }
        ids.push(r.get(0)?);
    }
    Ok(ids)
}

pub(super) fn read_findings(
    reader: &AnalysisReader,
    f: &QueryFilter,
    technique: Option<&str>,
    images: &[String],
) -> Result<Vec<AttackMapping>> {
    check_evaluation(&reader.conn, images)?;
    let ids = finding_ids(reader, f, technique)?;
    let mut stmt = reader
        .conn
        .prepare("SELECT finding_json FROM attack_finding_records WHERE finding_id=?")?;
    let mut rows = Vec::new();
    for id in ids.into_iter().skip(f.offset).take(f.effective_limit()) {
        let raw: String = stmt.query_row([id], |r| r.get(0))?;
        let mut m: AttackMapping = from_str(&raw).context("Invalid saved ATT&CK finding")?;
        if !f.detail {
            m.basis = None;
        }
        rows.push(m);
    }
    Ok(rows)
}

pub(super) fn read_chains(
    reader: &AnalysisReader,
    f: &QueryFilter,
    images: &[String],
) -> Result<Vec<AttackBehaviorChain>> {
    check_evaluation(&reader.conn, images)?;
    let ids = finding_ids(reader, f, None)?;
    let mut stmt=reader.conn.prepare("SELECT c.chain_json FROM attack_chain_records c WHERE EXISTS
       (SELECT 1 FROM attack_chain_stages s WHERE s.chain_id=c.chain_id AND s.finding_id IN (SELECT value FROM json_each(?1)))
       AND (?2 IS NULL OR c.chain_id=?2 COLLATE NOCASE OR EXISTS(SELECT 1 FROM json_each(c.chain_json,'$.technique_ids') WHERE value=?2 COLLATE NOCASE))
       ORDER BY c.chain_index LIMIT ?3 OFFSET ?4")?;
    let mut rows = stmt.query(params![
        to_string(&ids)?,
        f.query,
        i64::try_from(f.effective_limit()).unwrap_or(-1),
        f.offset
    ])?;
    let mut result = Vec::new();
    while let Some(r) = rows.next()? {
        result.push(from_str(&r.get::<_, String>(0)?)?);
    }
    Ok(result)
}
