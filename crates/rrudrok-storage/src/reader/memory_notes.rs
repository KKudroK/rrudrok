use super::{AnalysisReader, MAX_MEMORY_READ_BYTES};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

impl AnalysisReader {
    /// Per-thread samples with file, function and goroutine-stack matches saved during analyze.
    pub fn memory_thread_context(
        &self,
        node: Option<&str>,
        input: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db) = self.memory_node(node, "elf_thread_positions")?;
        require_core(db, input)?;
        let mut select=db.prepare("SELECT t.note_id,t.tid,lower(hex(t.instruction_va)),lower(hex(t.stack_va)),s.target_id
            FROM elf_notes n JOIN elf_thread_positions t USING(note_id) JOIN memory_sources s USING(input_id)
            WHERE n.input_id=? ORDER BY n.segment_index,n.ordinal LIMIT ? OFFSET ?")?;
        let mut q = select.query(params![
            input,
            limit.min(i64::MAX as usize),
            offset.min(i64::MAX as usize)
        ])?;
        let mut out = Vec::new();
        while let Some(r) = q.next()? {
            let note: i64 = r.get(0)?;
            let file_names = |register: &str| -> Result<Vec<String>> {
                let mut s = db.prepare_cached(
                    "SELECT m.path FROM elf_thread_files f JOIN elf_file_mappings m
                    ON m.note_id=f.mapping_note_id AND m.ordinal=f.mapping_ordinal
                    WHERE f.note_id=? AND f.register_name=? ORDER BY m.note_id,m.ordinal",
                )?;
                let paths = s
                    .query_map(params![note, register], |r| {
                        Ok(String::from_utf8_lossy(r.get_ref(0)?.as_blob()?).into_owned())
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                Ok(paths)
            };
            let mut funcs = db.prepare_cached(
                "SELECT u.name FROM elf_thread_code t JOIN code_units u USING(unit_id)
                WHERE t.note_id=? ORDER BY u.name,u.unit_id",
            )?;
            let mut stacks = db.prepare_cached(
                "SELECT g.goid FROM elf_thread_go_stacks t JOIN goroutines g ON g.id=t.goroutine_id
                WHERE t.note_id=? ORDER BY g.id",
            )?;
            let mut owners = db.prepare_cached(
                "SELECT process_key,host_pid,pod_uid,pod_namespace,pod_name FROM processes
                WHERE core_input_id=? AND target_id=? ORDER BY process_key",
            )?;
            let target: String = r.get(4)?;
            out.push(json!({"node":name,"node_id":id,"input_id":input,"target_id":target,"note_id":note,"tid":r.get::<_,u64>(1)?,
                "instruction_address":format!("0x{}",r.get::<_,String>(2)?),"stack_address":format!("0x{}",r.get::<_,String>(3)?),
                "instruction_files":file_names("rip")?,"stack_files":file_names("rsp")?,
                "functions":funcs.query_map([note],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?,
                "go_stack_matches":stacks.query_map([note],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?,
                "processes":owners.query_map(params![input,target],|r|Ok(json!({"process_key":r.get::<_,String>(0)?,"host_pid":r.get::<_,i64>(1)?,
                    "pod_uid":r.get::<_,Option<String>>(2)?,"namespace":r.get::<_,Option<String>>(3)?,"pod":r.get::<_,Option<String>>(4)?})))?.collect::<rusqlite::Result<Vec<_>>>()?
            }));
        }
        Ok(out)
    }

    pub fn memory_file_mappings(
        &self,
        node: Option<&str>,
        input: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db) = self.memory_node(node, "elf_file_mappings")?;
        require_core(db, input)?;
        let mut s=db.prepare("SELECT n.note_id,m.ordinal,hex(m.start_va),hex(m.end_va),m.path,m.page_offset,f.value,
            n.descriptor_offset+m.descriptor_offset,n.descriptor_offset+m.path_offset FROM elf_notes n
            JOIN elf_file_mappings m USING(note_id) JOIN elf_note_fields f ON f.note_id=n.note_id AND f.descriptor_offset=8
            WHERE n.input_id=? ORDER BY n.segment_index,n.ordinal,m.ordinal LIMIT ? OFFSET ?")?;
        let rows=s.query_map(params![input,limit.min(i64::MAX as usize),offset.min(i64::MAX as usize)],|r|Ok(json!({
            "node":name,"node_id":id,"input_id":input,"note_id":r.get::<_,i64>(0)?,"ordinal":r.get::<_,u64>(1)?,
            "start_address":format!("0x{}",r.get::<_,String>(2)?),"end_address":format!("0x{}",r.get::<_,String>(3)?),
            "path":String::from_utf8_lossy(r.get_ref(4)?.as_blob()?),"file_page_offset":r.get::<_,String>(5)?,"page_size":r.get::<_,String>(6)?,
            "source_offset":r.get::<_,u64>(7)?,"path_offset":r.get::<_,u64>(8)?
        })))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
    /// ELF metadata and analysis-time matches for instruction and stack addresses.
    /// Each offset is absolute in the Core file unless explicitly named descriptor_offset.
    pub fn memory_notes(
        &self,
        node: Option<&str>,
        input_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db) = self.memory_node(node, "elf_notes")?;
        require_core(db, input_id)?;
        let mut stmt=db.prepare("SELECT s.segment_index,s.file_offset,s.stored_size,s.declared_size,s.parse_issue,
            n.note_id,n.ordinal,n.header_offset,n.owner,n.note_type,n.kind,n.descriptor_offset,n.descriptor_size,n.decode_state
            FROM elf_note_segments s LEFT JOIN elf_notes n USING(input_id,segment_index)
            WHERE s.input_id=? ORDER BY s.segment_index,n.ordinal LIMIT ? OFFSET ?")?;
        let mut rows = stmt.query(params![
            input_id,
            limit.min(i64::MAX as usize),
            offset.min(i64::MAX as usize)
        ])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let note: Option<i64> = r.get(5)?;
            let mut row = json!({"node":name,"node_id":id,"input_id":input_id,"region":r.get::<_,u64>(0)?,
                "segment_offset":r.get::<_,u64>(1)?,"stored_bytes":r.get::<_,u64>(2)?,"declared_bytes":r.get::<_,u64>(3)?,
                "segment_issue":r.get::<_,Option<String>>(4)?,"note_id":note});
            if let Some(note) = note {
                row["ordinal"] = json!(r.get::<_, u64>(6)?);
                row["header_offset"] = json!(r.get::<_, u64>(7)?);
                row["owner"] = json!(r.get::<_, Option<String>>(8)?);
                row["note_type"] = json!(r.get::<_, u64>(9)?);
                row["kind"] = json!(r.get::<_, String>(10)?);
                row["descriptor_offset"] = json!(r.get::<_, u64>(11)?);
                row["descriptor_size"] = json!(r.get::<_, u64>(12)?);
                row["decode_state"] = json!(r.get::<_, String>(13)?);
                row["fields"] = json!(fields(db, note)?);
                row["file_mappings"] = json!(db.query_row(
                    "SELECT count(*) FROM elf_file_mappings WHERE note_id=?",
                    [note],
                    |r| r.get::<_, u64>(0)
                )?);
                let mut files=db.prepare_cached("SELECT t.register_name,m.path,hex(m.start_va),hex(m.end_va),m.note_id,m.ordinal
                    FROM elf_thread_files t JOIN elf_file_mappings m ON m.note_id=t.mapping_note_id AND m.ordinal=t.mapping_ordinal
                    WHERE t.note_id=? ORDER BY t.register_name,m.note_id,m.ordinal")?;
                row["register_file_matches"]=json!(files.query_map([note],|r|Ok(json!({"register":r.get::<_,String>(0)?,
                    "path":String::from_utf8_lossy(r.get_ref(1)?.as_blob()?),"start":r.get::<_,String>(2)?,"end":r.get::<_,String>(3)?,
                    "mapping_note_id":r.get::<_,i64>(4)?,"mapping_ordinal":r.get::<_,i64>(5)?})))?.collect::<rusqlite::Result<Vec<_>>>()?);
                let mut funcs=db.prepare_cached("SELECT u.unit_id,u.name,t.range_ordinal FROM elf_thread_code t JOIN code_units u USING(unit_id)
                    WHERE t.note_id=? ORDER BY u.unit_id,t.range_ordinal")?;
                row["instruction_function_matches"] = json!(funcs
                    .query_map([note], |r| Ok(json!({"unit_id":r.get::<_,String>(0)?,
                    "name":r.get::<_,String>(1)?,"range_ordinal":r.get::<_,i64>(2)?})))?
                    .collect::<rusqlite::Result<Vec<_>>>()?);
            }
            out.push(row);
        }
        Ok(out)
    }

    /// Read an exact, bounded byte window in an archived PT_NOTE segment, including unknown records and padding.
    pub fn memory_note_bytes(
        &self,
        node: Option<&str>,
        input_id: &str,
        region: u64,
        offset: u64,
        length: usize,
    ) -> Result<Value> {
        ensure!(
            (1..=MAX_MEMORY_READ_BYTES).contains(&length),
            "Length must be 1 to {MAX_MEMORY_READ_BYTES} bytes"
        );
        let (name, id, db) = self.memory_node(node, "elf_note_chunks")?;
        let uv: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if uv >= 12 {
            let nid: String = if let Some(ref s) = id {
                s.clone()
            } else {
                db.query_row(
                    "SELECT node_id FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1",
                    [],
                    |r| r.get(0),
                )?
            };
            let (base, stored): (u64, u64) = db
                .query_row(
                    "SELECT coalesce(file_offset,0), coalesce(file_size,0) FROM main.memory_regions
                     WHERE node_id=?1 AND input_id=?2 AND region_index=?3 AND region_kind='elf_pt_note'",
                    params![nid, input_id, region],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .context("ELF note segment not found")?;
            let end = offset
                .checked_add(length as u64)
                .context("Note range overflow")?;
            ensure!(
                end <= stored,
                "Requested bytes exceed the saved note segment"
            );
            let mut stmt = db.prepare(
                "SELECT relative_offset, max(relative_offset,?4), byte_length, encoding,
                    CASE WHEN encoding='raw'
                         THEN substr(data,max(?4-relative_offset,0)+1,min(byte_length,?5-relative_offset)-max(?4-relative_offset,0))
                         ELSE data END
                 FROM main.memory_extents
                 WHERE node_id=?1 AND input_id=?2 AND region_index=?3
                   AND relative_offset BETWEEN coalesce((SELECT max(relative_offset) FROM main.memory_extents WHERE node_id=?1 AND input_id=?2 AND region_index=?3 AND relative_offset<=?4), ?4) AND ?6
                 ORDER BY relative_offset",
            )?;
            let mut rows = stmt.query(params![nid, input_id, region, offset, end, end - 1])?;
            let mut bytes = Vec::with_capacity(length);
            while let Some(row) = rows.next()? {
                let at: u64 = row.get(0)?;
                let start: u64 = row.get(1)?;
                let raw_len: usize = usize::try_from(row.get::<_, i64>(2)?)?;
                let enc: String = row.get(3)?;
                let blob = row.get_ref(4)?.as_blob()?;
                if enc == "raw" {
                    ensure!(
                        start == offset + bytes.len() as u64 && !blob.is_empty(),
                        "Discontinuous note bytes"
                    );
                    bytes.extend_from_slice(blob);
                } else {
                    let decoded = crate::result_store::unpack_payload(&enc, raw_len, blob)?;
                    let seg_start = at.max(offset);
                    let stop = (at + decoded.len() as u64).min(end);
                    ensure!(
                        seg_start == offset + bytes.len() as u64 && stop > seg_start,
                        "Discontinuous note bytes"
                    );
                    bytes.extend_from_slice(
                        &decoded[(seg_start - at) as usize..(stop - at) as usize],
                    );
                }
            }
            ensure!(bytes.len() == length, "Incomplete note bytes");
            return Ok(json!({
                "node": name,
                "node_id": id,
                "input_id": input_id,
                "region": region,
                "relative_offset": offset,
                "source_offset": base + offset,
                "byte_length": length,
                "bytes_hex": hex::encode(bytes),
            }));
        }
        let (base, stored): (u64, u64) = db
            .query_row(
                "SELECT file_offset,stored_size FROM elf_note_segments
            WHERE input_id=? AND segment_index=?",
                params![input_id, region],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .context("ELF note segment not found")?;
        let end = offset
            .checked_add(length as u64)
            .context("Note range overflow")?;
        ensure!(
            end <= stored,
            "Requested bytes exceed the saved note segment"
        );
        let chunk = crate::elf_notes::CHUNK as u64;
        let mut stmt = db.prepare(
            "SELECT relative_offset,data FROM elf_note_chunks WHERE input_id=? AND segment_index=?
            AND relative_offset BETWEEN ? AND ? ORDER BY relative_offset",
        )?;
        let mut rows = stmt.query(params![input_id, region, offset / chunk * chunk, end - 1])?;
        let mut bytes = Vec::with_capacity(length);
        while let Some(row) = rows.next()? {
            let at: u64 = row.get(0)?;
            let data = row.get_ref(1)?.as_blob()?;
            let start = at.max(offset);
            let stop = (at + data.len() as u64).min(end);
            ensure!(
                start == offset + bytes.len() as u64 && stop > start,
                "Discontinuous note bytes"
            );
            bytes.extend_from_slice(&data[(start - at) as usize..(stop - at) as usize]);
        }
        ensure!(bytes.len() == length, "Incomplete note bytes");
        Ok(
            json!({"node":name,"node_id":id,"input_id":input_id,"region":region,"relative_offset":offset,
            "source_offset":base+offset,"byte_length":length,"bytes_hex":hex::encode(bytes)}),
        )
    }
}

fn require_core(db: &Connection, input: &str) -> Result<()> {
    let source: Option<String> = db
        .query_row(
            "SELECT address_space FROM memory_sources WHERE input_id=?",
            [input],
            |r| r.get(0),
        )
        .optional()?;
    ensure!(
        source.as_deref() == Some("process_virtual"),
        "Select a saved Core input for ELF notes"
    );
    Ok(())
}

fn fields(db: &Connection, note: i64) -> Result<Vec<Value>> {
    let mut q=db.prepare_cached("SELECT name,value,encoding,descriptor_offset,byte_length FROM elf_note_fields WHERE note_id=? ORDER BY descriptor_offset")?;
    let result=q.query_map([note],|r|Ok(json!({"name":r.get::<_,String>(0)?,"value":r.get::<_,String>(1)?,
        "encoding":r.get::<_,String>(2)?,"descriptor_offset":r.get::<_,u64>(3)?,"byte_length":r.get::<_,u64>(4)?})))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(result)
}
