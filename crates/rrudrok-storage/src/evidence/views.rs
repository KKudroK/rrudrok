use crate::reader::DbCapabilities;
use anyhow::{ensure, Result};
use rusqlite::Connection;

// The reader has one public shape for both generations. Fields that are subsequently
// enriched (e.g. Pod attribution), legacy record IDs and exact address spellings stay in
// their existing projections. All mapped fields come from the sealed typed observation.
pub(crate) fn bind(db: &Connection, caps: &DbCapabilities) -> Result<()> {
    bind_from(db, caps, false)
}
pub(crate) fn bind_from(db: &Connection, caps: &DbCapabilities, scoped: bool) -> Result<()> {
    if !caps.has_table("fact_set") {
        return Ok(());
    }
    let lightweight: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM storage_state WHERE key='lightweight_staging' AND value='1')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if lightweight {
        return Ok(());
    }
    let sealed:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM published p JOIN fact_set f USING(fact_set_id)
                     JOIN relation_set r USING(relation_set_id) WHERE p.slot=1 AND f.state='ready' AND r.state='ready')",[],|r|r.get(0))?;
    ensure!(
        sealed,
        "Analysis incomplete: evidence generations are not ready"
    );
    let raw = |name: &str| {
        if scoped {
            format!("reader_source_{name}")
        } else {
            format!("main.{name}")
        }
    };
    let refs = raw("record_refs");
    let master = if scoped { "" } else { "main." };
    // Every engine record (including Native/Rust, isolation, credentials and file
    // recovery) has an indexed byte range. Its public identifier and digest stay stable.
    db.execute_batch(&format!("CREATE TEMP VIEW record_refs AS
        SELECT r.record_id,r.kind,r.engine,r.target_id,r.input_id,i.relative_locator AS path,
               s.file_offset AS byte_offset,s.byte_length,r.sha256,r.source_file,r.source_pointer,r.schema_version
        FROM {refs} r JOIN {master}source_input i ON i.capture_id=1 AND i.input_key='pack:'||r.path
        JOIN {master}source_span s ON s.input_id=i.input_id AND s.span_key=r.record_id
        JOIN {master}fact_input fi ON fi.input_id=i.input_id AND fi.capture_id=i.capture_id
        JOIN {master}published g ON g.fact_set_id=fi.fact_set_id AND g.slot=1;"))?;
    for source in super::domains::FAMILIES
        .iter()
        .filter(|s| !s.projection.is_empty())
    {
        let (table, key, kind, fields) = (source.table, source.key, source.kind, source.projection);
        let original = raw(table);
        let metadata = if scoped { original.as_str() } else { table };
        let mut get = db.prepare(&format!("PRAGMA table_info({metadata})"))?;
        let cols = get
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let projection: Vec<_> = cols
            .iter()
            .map(|c| {
                if let Some((_, typed)) = fields.iter().find(|(legacy, _)| legacy == c) {
                    format!("o.{typed} AS \"{c}\"")
                } else {
                    format!("s.\"{c}\"")
                }
            })
            .collect();
        db.execute_batch(&format!(
            "CREATE TEMP VIEW {table} AS SELECT {} FROM {original} s
            JOIN {master}fact f ON f.natural_key=s.{key} AND f.kind='{kind}' AND f.capture_id=1
            JOIN {master}published g ON g.fact_set_id=f.fact_set_id AND g.slot=1
            JOIN {master}{kind}_obs o ON o.fact_id=f.fact_id",
            projection.join(",")
        ))?;
    }
    let chains = raw("cross_layer_chains");
    let mut columns = db.prepare(if scoped {
        "PRAGMA table_info(reader_source_cross_layer_chains)"
    } else {
        "PRAGMA main.table_info(cross_layer_chains)"
    })?;
    let mut names = columns
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for column in &mut names {
        *column = if column == "basis_json" {
            "CASE WHEN a.fact_id IS NOT NULL AND json_type(c.basis_json,'$.response_code')='integer'
             THEN json_set(c.basis_json,'$.response_code',a.response_code) ELSE c.basis_json END AS basis_json".into()
        } else {
            format!("c.\"{column}\"")
        };
    }
    db.execute_batch(&format!("CREATE TEMP VIEW cross_layer_chains AS SELECT {} FROM {chains} c
        LEFT JOIN {master}relation r ON r.relation_set_id=(SELECT relation_set_id FROM {master}published WHERE slot=1)
                 AND r.name='finding_source_event' AND r.instance_key=c.chain_id
        LEFT JOIN {master}relation_member m ON m.relation_id=r.relation_id AND m.role='server_record' AND m.ordinal=0
        LEFT JOIN {master}api_obs a ON a.fact_id=m.fact_id",names.join(",")))?;
    Ok(())
}
