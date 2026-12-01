//! Capture-scoped observations shared by storage projections and semantic analysis.
mod domains;
pub(crate) mod events;
pub(crate) mod packs;
mod relations;
mod structure_view;
mod structures;
mod views;
pub(super) use views::{bind as bind_reader, bind_from};
pub(super) fn reader_projection(name: &str) -> bool {
    matches!(name, "record_refs" | "cross_layer_chains")
        || domains::FAMILIES
            .iter()
            .any(|f| f.table == name && !f.projection.is_empty())
}

use crate::writer::WriteParams;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, Transaction};
use serde_json::json;
use sha2::{Digest, Sha256};

pub(super) fn install(conn: &Connection) -> Result<()> {
    conn.execute_batch(include_str!("../../sql/evidence/schema.sql"))
        .context("install analysis evidence and relation schema")
}

pub(super) fn collect_staging(
    tx: &Transaction<'_>,
    p: &WriteParams<'_>,
    node: &str,
    boot: &str,
) -> Result<()> {
    collect_inner(tx, p, node, boot, true)
}

#[allow(dead_code)]
fn collect_inner(
    tx: &Transaction<'_>,
    p: &WriteParams<'_>,
    node: &str,
    boot: &str,
    lightweight: bool,
) -> Result<()> {
    tx.execute("INSERT INTO case_info VALUES(1,?,1)", [p.run_id])?;
    tx.execute("INSERT INTO capture(capture_id,capture_key,node_key,boot_id,started_utc,ended_utc)
                SELECT 1,?, ?,NULLIF(?,'unknown'),capture_started_utc,capture_finished_utc FROM capture_nodes LIMIT 1",
               params![p.kernel_report.kernel.case.manifest_sha256,node,boot])?;
    tx.execute_batch("INSERT INTO source_input(capture_id,input_key,role,relative_locator,byte_size,sha256,availability,started_utc,ended_utc)
        SELECT 1,input_id,CASE input_kind WHEN 'kernel_lime' THEN 'lime' WHEN 'kernel_isf' THEN 'isf'
            WHEN 'poddump_core' THEN 'core' WHEN 'poddump_manifest' THEN 'pod_manifest' ELSE input_kind END,
            input_id,size_bytes,CASE WHEN length(sha256)=64 THEN unhex(sha256) END,'available',captured_started_at,captured_ended_at
        FROM inputs ORDER BY input_id;
        INSERT INTO source_input(capture_id,input_key,role,relative_locator,availability)
        VALUES(1,'index','decoded_records','analysis.db','available');
        INSERT INTO source_input(capture_id,input_key,role,relative_locator,availability)
        SELECT 1,'pack:'||path,'decoded_pack',path,'available'
        FROM (SELECT path FROM record_refs UNION SELECT 'records/details.jsonl' UNION SELECT 'details/kernel/files/files.jsonl'
              UNION SELECT 'blobs/socket_messages.bin');")?;
    let pairs: Vec<_> = p
        .pod_targets
        .iter()
        .filter_map(|t| {
            p.pod_manifests
                .iter()
                .position(|m| m.manifest_path == t.manifest_path)
                .map(|i| {
                    (
                        format!("core:{}", t.target_id),
                        format!("pod:manifest:{i}"),
                        &t.target_id,
                    )
                })
        })
        .collect();
    let cores: i64 = tx.query_row(
        "SELECT count(*) FROM source_input WHERE role='core'",
        [],
        |r| r.get(0),
    )?;
    let mode = if cores > 0 && pairs.len() == cores as usize {
        "native"
    } else {
        "partial"
    };
    // Unhashed input fingerprints are run-local. Never reuse them as content identities.
    let config = json!({"format":1,"package":env!("CARGO_PKG_VERSION"),"scope":"node","capture":p.kernel_report.kernel.case.manifest_sha256});
    let hash = hex::encode(Sha256::digest(config.to_string().as_bytes()));
    tx.execute(
        "INSERT INTO fact_set VALUES(1,?,?,?,'building',?,NULL)",
        params![p.run_id, config.to_string(), hash, mode],
    )?;
    tx.execute_batch("INSERT INTO fact_capture VALUES(1,1); INSERT INTO fact_input SELECT 1,1,input_id FROM source_input;")?;
    for (core, manifest, target) in pairs {
        tx.execute("INSERT INTO core_binding SELECT 1,1,c.input_id,m.input_id,? FROM source_input c, source_input m WHERE c.input_key=? AND m.input_key=?",
             params![target,core,manifest])?;
    }
    if lightweight {
        domains::store(tx).context("index decoded observation families")?;
        events::collect(tx, p).context("store unfiltered audit and network records")?;
        tx.execute(
            "INSERT OR REPLACE INTO storage_state VALUES('lightweight_staging','1')",
            [],
        )?;
    } else {
        domains::store(tx).context("index decoded observation families")?;
        events::collect(tx, p).context("store unfiltered audit and network records")?;
        structures::collect(tx, p).context("store kernel structure members")?;
    }
    Ok(())
}

pub(super) fn finish_extraction(tx: &Transaction<'_>) -> Result<()> {
    let lightweight: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM storage_state WHERE key='lightweight_staging' AND value='1')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !lightweight {
        domains::finish_extraction(tx)?;
    }
    tx.execute("UPDATE fact_set SET state='ready' WHERE fact_set_id=1", [])
        .context("seal observations")?;
    tx.execute("INSERT INTO published(slot,fact_set_id) VALUES(1,1)", [])?;
    tx.execute(
        "INSERT INTO storage_state VALUES('evidence_format','1')",
        [],
    )?;
    Ok(())
}

fn index_records(tx: &Connection) -> Result<()> {
    tx.execute_batch("INSERT INTO source_span(capture_id,input_id,span_key,form,file_offset,byte_length)
        SELECT 1,i.input_id,r.record_id,'bytes',r.byte_offset,r.byte_length FROM record_refs r
        JOIN source_input i ON i.capture_id=1 AND i.input_key='pack:'||r.path
        WHERE NOT EXISTS(SELECT 1 FROM source_span s WHERE s.input_id=i.input_id AND s.span_key=r.record_id);")?;
    Ok(())
}

pub(super) fn correlate(tx: &Transaction<'_>) -> Result<()> {
    let lightweight: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM storage_state WHERE key='lightweight_staging' AND value='1')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if lightweight {
        tx.execute(
            "INSERT INTO relation_set VALUES(1, 1, 'staging', 'one-capture', 'building', NULL)",
            [],
        )?;
        tx.execute(
            "UPDATE relation_set SET state='ready' WHERE relation_set_id=1",
            [],
        )?;
        tx.execute("UPDATE published SET relation_set_id=1 WHERE slot=1", [])?;
        return Ok(());
    }
    // Isolation and other relation builders can add evidence records to a pack.
    index_records(tx)?;
    for family in domains::FAMILIES {
        let table = family.table;
        let key = family.key;
        let missing: bool = tx.query_row(
            &format!(
                "SELECT EXISTS(SELECT 1 FROM {table} s WHERE NOT EXISTS
            (SELECT 1 FROM fact f WHERE f.fact_set_id=1 AND f.capture_id=1
             AND f.kind=?1 AND f.natural_key=CAST(s.{key} AS TEXT)))"
            ),
            [family.kind],
            |r| r.get(0),
        )?;
        anyhow::ensure!(!missing, "Unindexed observation in {table}");
    }
    let complete: bool = tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM record_refs r
        LEFT JOIN source_input i ON i.capture_id=1 AND i.input_key='pack:'||r.path
        LEFT JOIN source_span s ON s.input_id=i.input_id AND s.span_key=r.record_id
        WHERE s.span_id IS NULL OR s.file_offset<>r.byte_offset OR s.byte_length<>r.byte_length)",
        [],
        |r| r.get(0),
    )?;
    anyhow::ensure!(
        complete,
        "Record pack index disagrees with evidence byte ranges"
    );
    relations::store(tx).context("resolve observation relationships")?;
    tx.execute("UPDATE published SET relation_set_id=1 WHERE slot=1", [])?;
    Ok(())
}

pub(super) fn coverage(
    db: &Connection,
    family: &str,
    subject: &str,
    scope: &str,
    state: &str,
) -> Result<i64> {
    Ok(db.query_row(
        "INSERT INTO read_coverage(fact_set_id,capture_id,subject_key,family,scope_key,state)
             VALUES(1,1,?,?,?,?) RETURNING coverage_id",
        params![subject, family, scope, state],
        |r| r.get(0),
    )?)
}

fn fact(
    db: &Connection,
    kind: &str,
    key: &str,
    span: i64,
    coverage: i64,
    decoder: &str,
    detail: Option<&str>,
) -> Result<i64> {
    Ok(db.query_row("INSERT INTO fact(fact_set_id,capture_id,kind,natural_key,primary_span,coverage_id,
        certainty,decoder,decoder_version,detail_json) VALUES(1,1,?,?,?,?,'observed',?,'1',?) RETURNING fact_id",
        params![kind,key,span,coverage,decoder,detail],|r|r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_schema_registers_every_obs_kind_and_enforces_immutability() {
        let conn = Connection::open_in_memory().unwrap();
        install(&conn).unwrap();

        let obs_tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%_obs' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let kinds: Vec<String> = conn
            .prepare("SELECT kind FROM fact_kind ORDER BY kind")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();

        assert_eq!(obs_tables.len(), kinds.len());
        for table in &obs_tables {
            let expected = table.trim_end_matches("_obs");
            assert!(
                kinds.iter().any(|k| k == expected),
                "missing kind for {table}"
            );
        }

        conn.execute("INSERT INTO case_info VALUES(1,'case-1',1)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO capture(capture_id,case_slot,capture_key,node_key) VALUES(1,1,'cap-1','node-1')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_input(input_id,capture_id,input_key,role,relative_locator,availability) VALUES(1,1,'in-1','lime','memory.lime','available')",
            [],
        )
        .unwrap();
        assert!(conn
            .execute(
                "INSERT INTO fact_set VALUES(1,'gen','{}','cfg','ready','validation',NULL)",
                [],
            )
            .is_err());
        conn.execute(
            "INSERT INTO fact_set VALUES(1,'gen','{}','cfg','building','validation',NULL)",
            [],
        )
        .unwrap();
        assert!(conn
            .execute("UPDATE fact_set SET state='ready' WHERE fact_set_id=1", [])
            .is_err());
        conn.execute("INSERT INTO fact_capture VALUES(1,1)", [])
            .unwrap();
        conn.execute("INSERT INTO fact_input VALUES(1,1,1)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO read_coverage(coverage_id,fact_set_id,capture_id,subject_key,family,scope_key,state) VALUES(1,1,1,'sub','process','all','complete')",
            [],
        )
        .unwrap();
        conn.execute("UPDATE fact_set SET state='ready' WHERE fact_set_id=1", [])
            .unwrap();
        assert!(conn
            .execute(
                "UPDATE fact_set SET config_digest='tamper' WHERE fact_set_id=1",
                []
            )
            .is_err());
        assert!(conn
            .execute("DELETE FROM fact_set WHERE fact_set_id=1", [])
            .is_err());
    }
}
