use super::AnalysisReader;
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

// Relative offsets inside a field can cross discontiguous LiME pages.
fn fields(db: &Connection, kind: &str, address: &str) -> Result<Vec<Value>> {
    let mut find=db.prepare_cached("SELECT member,status,value_text,field_address,hex(inline_bytes),bit_width
        FROM kernel_field_reads WHERE owner_type=?1 AND owner_address=?2 AND (
            ?1='eventpoll' OR member='$layout' OR (?1='file' AND member IN ('f_op','private_data'))
            OR (?1='pipe_inode_info' AND member IN ('head','tail','readers','writers','ring_size','max_usage','head_tail'))
            OR (?1='eventfd_ctx' AND member IN ('count','id','flags'))) ORDER BY member")?;
    let mut provenance=db.prepare_cached("SELECT relative_offset,physical_address,source_offset,byte_length
        FROM kernel_field_spans WHERE owner_type=? AND owner_address=? AND member=? ORDER BY relative_offset")?;
    let mut rows = find.query(params![kind, address])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let member: String = r.get(0)?;
        let spans = provenance
            .query_map(params![kind, address, member], |s| {
                Ok(json!({
                    "relative_offset":s.get::<_,u64>(0)?,"physical_address":s.get::<_,String>(1)?,
                    "source_offset":s.get::<_,u64>(2)?,"byte_length":s.get::<_,u64>(3)?
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let raw: String = r.get(4)?;
        out.push(json!({"member":member,"status":r.get::<_,String>(1)?,"value":r.get::<_,Option<String>>(2)?,
            "field_address":r.get::<_,Option<String>>(3)?,"raw_hex":(!raw.is_empty()).then_some(raw),
            "bit_width":r.get::<_,Option<u64>>(5)?,"input_id":"lime:primary","spans":spans}));
    }
    Ok(out)
}

impl AnalysisReader {
    /// Kernel FD observations associated with the exact process of the selected Core.
    pub fn memory_resources(
        &self,
        node: Option<&str>,
        input: &str,
        fd: Option<i64>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (node_name, node_id, db) = self.memory_node(node, "memory_resource_files")?;
        let space: Option<String> = db
            .query_row(
                "SELECT address_space FROM memory_sources WHERE input_id=?",
                [input],
                |r| r.get(0),
            )
            .optional()?;
        ensure!(
            space.as_deref() == Some("process_virtual"),
            "Select a saved process Core input for resource links"
        );
        ensure!(fd.is_none_or(|n| n >= 0), "FD must be nonnegative");
        let filter = if fd.is_some() {
            "AND f.fd_number=?4"
        } else {
            ""
        };
        let sql=format!("SELECT f.fd_row_id,f.fd_number,k.process_key,p.host_pid,p.target_id,p.pod_uid,k.file_address,k.path,k.kind,
            f.status,f.target_type,f.target_address,f.f_op_symbol,k.binding_pointer,k.detail_file,f.resource_id,f.file_key
            FROM memory_resource_files f JOIN kernel_fds k ON k.id=f.fd_row_id JOIN processes p ON p.process_key=k.process_key
            WHERE f.input_id=?1 {filter} ORDER BY f.fd_number,f.fd_row_id LIMIT ?2 OFFSET ?3");
        let mut stmt = db.prepare(&sql)?;
        let page = i64::try_from(limit).unwrap_or(i64::MAX);
        let start = i64::try_from(offset).unwrap_or(i64::MAX);
        let mut rows = if let Some(fd) = fd {
            stmt.query(params![input, page, start, fd])?
        } else {
            stmt.query(params![input, page, start])?
        };
        let mut go=db.prepare_cached("SELECT o.object_id,o.type_name,lower(hex(o.address)),o.record_id,b.binding_id,b.record_id,b.confidence
            FROM memory_resource_objects l JOIN runtime_objects o USING(object_id)
            JOIN runtime_resource_bindings b USING(binding_id) WHERE l.fd_row_id=? ORDER BY o.object_id,b.binding_id")?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let row: i64 = r.get(0)?;
            let target: Option<String> = r.get(10)?;
            let va: Option<String> = r.get(11)?;
            let properties = match (&target, &va) {
                (Some(kind), Some(address)) => fields(db, kind, address)?,
                _ => Vec::new(),
            };
            let objects=go.query_map([row],|o|Ok(json!({"object_id":o.get::<_,String>(0)?,"type_name":o.get::<_,Option<String>>(1)?,
                "address":o.get::<_,String>(2)?,"record_id":o.get::<_,String>(3)?,"binding_id":o.get::<_,String>(4)?,
                "binding_record_id":o.get::<_,String>(5)?,"confidence":o.get::<_,Option<String>>(6)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
            out.push(json!({"node":node_name,"node_id":node_id,"input_id":input,"fd":r.get::<_,i64>(1)?,"process_key":r.get::<_,String>(2)?,
                "host_pid":r.get::<_,i64>(3)?,"target_id":r.get::<_,String>(4)?,"pod_uid":r.get::<_,Option<String>>(5)?,
                "file_address":r.get::<_,String>(6)?,"path":r.get::<_,Option<String>>(7)?,"kind":r.get::<_,Option<String>>(8)?,
                "status":r.get::<_,String>(9)?,"target_type":target,"target_address":va,"f_op_symbol":r.get::<_,Option<String>>(12)?,
                "fd_locator":{"record":r.get::<_,String>(14)?,"pointer":r.get::<_,String>(13)?},"resource_id":r.get::<_,Option<String>>(15)?,
                "file_fields":fields(db,"file",&r.get::<_,String>(16)?)?,"fields":properties,"go_objects":objects}));
        }
        Ok(out)
    }
}
