//! Storage used by the public Reader when a result is moved without its exports.
use crate::reader::{DbCapabilities, SubNodeHandle};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const CHUNK: usize = 256 * 1024;
const PACKS: [&str; 6] = [
    "records/details.jsonl",
    "details/kernel/files/files.jsonl",
    "blobs/captured.bin",
    "blobs/kernel_structures.bin",
    "blobs/audit_runs.bin",
    "blobs/socket_messages.bin",
];

fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}
fn literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub(crate) fn save_packs(db: &Connection, dir: &Path, prefix: &str, required: bool) -> Result<()> {
    let mut put = db.prepare_cached("INSERT INTO evidence_pack_chunks VALUES(?,?,?)")?;
    let mut buffer = vec![0; CHUNK];
    for path in PACKS {
        let file = dir.join(path);
        if (!required || !PACKS[..3].contains(&path)) && !file.is_file() {
            continue;
        }
        let mut input = File::open(file)?;
        let mut offset = 0;
        let size = input.metadata()?.len();
        while offset < size {
            let len = (size - offset).min(CHUNK as u64) as usize;
            input.read_exact(&mut buffer[..len])?;
            put.execute(params![format!("{prefix}{path}"), offset, &buffer[..len]])?;
            offset += len as u64;
        }
    }
    Ok(())
}
pub(crate) fn read_range(
    db: &Connection,
    dir: &Path,
    path: &str,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>> {
    ensure!(
        Path::new(path)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_))),
        "Invalid evidence pack path"
    );
    let end = offset
        .checked_add(len as u64)
        .context("Invalid evidence range")?;
    let mut data = Vec::new();
    let first = offset / CHUNK as u64 * CHUNK as u64;
    // Legacy results only have the external pack. A v10 node scope exposes its own local paths.
    let sql = "SELECT max(byte_offset,?4),
        substr(data,max(?4-byte_offset,0)+1,min(length(data),?3-byte_offset)-max(?4-byte_offset,0))
        FROM evidence_pack_chunks WHERE pack_path=?1 AND byte_offset>=?2 AND byte_offset<?3 ORDER BY byte_offset";
    if let Ok(mut stmt) = db.prepare_cached(sql) {
        let mut rows = stmt.query(params![path, first, end, offset])?;
        while let Some(row) = rows.next()? {
            let start: u64 = row.get(0)?;
            let bytes = row.get_ref(1)?.as_blob()?;
            ensure!(
                start == offset + data.len() as u64 && !bytes.is_empty(),
                "Discontinuous stored evidence"
            );
            data.extend_from_slice(bytes);
        }
        if data.len() == len {
            return Ok(data);
        }
        ensure!(data.is_empty(), "Incomplete stored evidence");
    }
    let full = dir
        .join(path)
        .canonicalize()
        .with_context(|| format!("Missing evidence pack {path}"))?;
    ensure!(
        full.starts_with(dir.canonicalize()?),
        "Evidence pack outside analysis directory"
    );
    let mut file = File::open(full)?;
    ensure!(
        end <= file.metadata()?.len(),
        "Evidence range exceeds pack length"
    );
    file.seek(SeekFrom::Start(offset))?;
    data.resize(len, 0);
    file.read_exact(&mut data)?;
    Ok(data)
}

pub(crate) fn save_extents(
    db: &Connection,
    case: &rrudrok_core::capture::DumpCase,
    id: &str,
    extents: &[rrudrok_kernel::page_cache::FileExtent],
) -> Result<()> {
    let mut put =
        db.prepare_cached("INSERT INTO recovered_content VALUES(?,?) ON CONFLICT DO NOTHING")?;
    let mut link = db.prepare_cached("INSERT INTO cached_file_extents VALUES(?,?,?,?,?,?)")?;
    for extent in extents {
        let mut relative = 0;
        while relative < extent.length {
            let addr = extent
                .phys_addr
                .checked_add(relative)
                .context("Physical address overflow")?;
            let offset = extent
                .file_offset
                .checked_add(relative)
                .context("File offset overflow")?;
            // Reads are page bounded, so a missing page cannot hide its neighbors.
            let len = (extent.length - relative).min(4096 - (addr % 4096));
            let (hash, issue) = match case.read_physical(addr, len as usize) {
                Ok(bytes) => {
                    let hash: [u8; 32] = Sha256::digest(&bytes).into();
                    put.execute(params![hash, bytes])?;
                    (Some(hash), None)
                }
                Err(error) => (None, Some(error.to_string())),
            };
            link.execute(params![id, offset, addr, len, hash, issue])?;
            relative += len;
        }
    }
    Ok(())
}
pub(crate) fn read_extent(db: &Connection, id: &str, addr: u64, len: usize) -> Result<Vec<u8>> {
    let end = addr
        .checked_add(len as u64)
        .context("Invalid physical range")?;
    let mut data = Vec::with_capacity(len);
    let mut stmt=db.prepare_cached("SELECT e.physical_address,e.read_error,e.content_sha256,c.content_bytes
        FROM cached_file_extents e LEFT JOIN recovered_content c ON c.sha256=e.content_sha256
        WHERE e.file_id=?1 AND e.physical_address<=?2 AND e.physical_address+e.byte_length>?2 ORDER BY e.physical_address DESC LIMIT 1")?;
    while data.len() < len {
        let cursor = addr + data.len() as u64;
        type CachedExtent = (u64, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>);
        let (start, issue, hash, bytes): CachedExtent = stmt
            .query_row(params![id, cursor], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
        let bytes =
            bytes.with_context(|| issue.unwrap_or_else(|| "Missing cached bytes".into()))?;
        ensure!(
            Some(Sha256::digest(&bytes).as_slice()) == hash.as_deref(),
            "Cached content digest mismatch"
        );
        let a = (cursor - start) as usize;
        let b = bytes.len().min((end - start) as usize);
        ensure!(a < b, "Invalid cached content range");
        data.extend_from_slice(&bytes[a..b]);
    }
    Ok(data)
}

// Retain local keys for every Reader query, including addresses and PIDs that recur
// on different machines. Cross-node views continue to use the public cluster keys.
pub(crate) fn merge_node(db: &mut Connection, slug: &str, dir: &Path) -> Result<()> {
    let source = dir.join("analysis.db");
    ensure!(
        source.is_file(),
        "Missing node catalog {}",
        source.display()
    );
    db.execute(
        "ATTACH DATABASE ? AS node_source",
        [source.to_string_lossy()],
    )?;
    let result = (|| -> Result<()> {
        let version: i64 = db.query_row("PRAGMA node_source.user_version", [], |r| r.get(0))?;
        let names=db.prepare("SELECT name FROM node_source.sqlite_schema WHERE (type='table' OR name IN ('current_fact','current_relation')) AND name NOT GLOB 'sqlite_*' ORDER BY name")?
            .query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let tx = db.transaction()?;
        for name in names {
            if name.starts_with("attack_")
                || matches!(
                    name.as_str(),
                    "node_reader_tables"
                        | "evidence_pack_chunks"
                        | "cached_file_extents"
                        | "recovered_content"
                        | "indicator_evidence"
                )
            {
                continue;
            }
            let table = ident(&name);
            let scoped = ident(&format!("node_local_{name}"));
            let cols = tx
                .prepare(&format!("PRAGMA node_source.table_info({table})"))?
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let columns = cols.iter().map(|s| ident(s)).collect::<Vec<_>>().join(",");
            tx.execute_batch(&format!("CREATE TABLE IF NOT EXISTS {scoped} AS SELECT CAST(NULL AS TEXT) AS source_node_id,{columns} FROM node_source.{table} WHERE 0"))?;
            let existing = tx
                .prepare(&format!("PRAGMA main.table_info({scoped})"))?
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for col in &cols {
                if !existing.contains(col) {
                    tx.execute_batch(&format!("ALTER TABLE {scoped} ADD COLUMN {}", ident(col)))?;
                }
            }
            tx.execute(&format!("INSERT INTO {scoped}(source_node_id,{columns}) SELECT ?,{columns} FROM node_source.{table}"),[slug])?;
            tx.execute(
                "INSERT INTO node_reader_tables VALUES(?,?,?,?)",
                params![slug, name, serde_json::to_string(&cols)?, version],
            )?;
            let key = ident(&cols[0]);
            tx.execute_batch(&format!(
                "CREATE INDEX IF NOT EXISTS {} ON {scoped}(source_node_id,{key})",
                ident(&format!("idx_node_local_{name}"))
            ))?;
            // Preserve lookup performance for non-primary join columns in the public Reader.
            let indexes = tx
                .prepare(&format!("PRAGMA node_source.index_list({table})"))?
                .query_map([], |r| r.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for index in indexes {
                let keys = tx
                    .prepare(&format!("PRAGMA node_source.index_info({})", ident(&index)))?
                    .query_map([], |r| r.get::<_, Option<String>>(2))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let keys = keys
                    .into_iter()
                    .flatten()
                    .map(|s| ident(&s))
                    .collect::<Vec<_>>()
                    .join(",");
                if !keys.is_empty() && keys != key {
                    tx.execute_batch(&format!(
                        "CREATE INDEX IF NOT EXISTS {} ON {scoped}(source_node_id,{keys})",
                        ident(&format!("node_idx_{index}"))
                    ))?;
                }
            }
        }
        let prefix = format!("nodes/{slug}/");
        if version >= 10 {
            tx.execute("INSERT INTO evidence_pack_chunks SELECT ?||pack_path,byte_offset,data FROM node_source.evidence_pack_chunks",[prefix])?;
            tx.execute_batch("INSERT OR IGNORE INTO recovered_content SELECT * FROM node_source.recovered_content")?;
            tx.execute("INSERT INTO cached_file_extents SELECT ?||':'||file_id,file_offset,physical_address,byte_length,content_sha256,read_error FROM node_source.cached_file_extents",[slug])?;
        } else {
            save_packs(&tx, dir, &prefix, false)?;
        }
        tx.commit()?;
        Ok(())
    })();
    db.execute_batch("DETACH DATABASE node_source")?;
    result
}

pub(crate) fn node_handle(
    path: &Path,
    dir: &Path,
    node_id: String,
    node_name: String,
) -> Result<SubNodeHandle> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let node = literal(&node_id);
    let mut caps = DbCapabilities::default();
    let uses_facts: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM node_reader_tables WHERE node_id=? AND table_name='fact_set')",
        [&node_id],
        |r| r.get(0),
    )?;
    {
        let mut stmt=conn.prepare("SELECT table_name,column_names_json,source_schema_version FROM node_reader_tables WHERE node_id=?")?;
        let mut rows = stmt.query([&node_id])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let cols: Vec<String> = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
            caps.user_version = row.get(2)?;
            let columns = cols.iter().map(|s| ident(s)).collect::<Vec<_>>().join(",");
            let view = if uses_facts && crate::evidence::reader_projection(&name) {
                format!("reader_source_{name}")
            } else {
                name.clone()
            };
            conn.execute_batch(&format!(
                "CREATE TEMP VIEW {} AS SELECT {columns} FROM main.{} WHERE source_node_id={node}",
                ident(&view),
                ident(&format!("node_local_{name}"))
            ))?;
            caps.tables.insert(name.clone());
            caps.columns.insert(name, cols.into_iter().collect());
        }
    }
    ensure!(
        !caps.tables.is_empty(),
        "Missing saved Reader tables for node {node_id}"
    );
    let packs=PACKS.iter().map(|path|format!("SELECT {} AS pack_path,byte_offset,data FROM main.evidence_pack_chunks WHERE pack_path={}",literal(path),literal(&format!("nodes/{node_id}/{path}")))).collect::<Vec<_>>();
    conn.execute_batch(&format!(
        "CREATE TEMP VIEW evidence_pack_chunks AS {}",
        packs.join(" UNION ALL ")
    ))?;
    caps.tables.insert("evidence_pack_chunks".into());
    crate::evidence::bind_from(&conn, &caps, true)?;
    Ok(SubNodeHandle {
        dir: dir.to_owned(),
        conn,
        caps,
        node_id,
        node_name,
    })
}
