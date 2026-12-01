//! Queries against the self-contained node inventory. All offsets in the response
//! are relative to the original input file unless explicitly identified otherwise.
use super::{AnalysisReader, DbCapabilities, QueryFilter};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::{json, Value};

pub const MAX_MEMORY_READ_BYTES: usize = 65_536;

pub(crate) struct Node<'a> {
    pub(crate) name: String,
    pub(crate) id: Option<&'a str>,
    pub(crate) db: &'a Connection,
    pub(crate) caps: &'a DbCapabilities,
}

impl Node<'_> {
    fn require(&self, table: &str) -> Result<()> {
        ensure!(self.caps.has_table(table),
            "This result has no saved {table} for the selected node. Run analyze in a new output directory.");
        Ok(())
    }
}

fn page_arg(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn v12_node_id(db: &Connection, id: Option<&str>) -> Result<String> {
    match id {
        Some(s) => Ok(s.to_string()),
        None => Ok(db.query_row(
            "SELECT node_id FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1",
            [],
            |r| r.get(0),
        )?),
    }
}

impl AnalysisReader {
    pub(crate) fn memory_nodes(&self, selected: Option<&str>) -> Result<Vec<Node<'_>>> {
        let mut nodes = if self.sub_nodes.is_empty() {
            vec![Node {
                name: self.default_node_name(),
                id: None,
                db: &self.conn,
                caps: &self.caps,
            }]
        } else {
            self.sub_nodes
                .iter()
                .map(|s| Node {
                    name: s.node_name.clone(),
                    id: Some(&s.node_id),
                    db: &s.conn,
                    caps: &s.caps,
                })
                .collect()
        };
        if let Some(value) = selected {
            let matches_id = nodes.iter().any(|n| n.id == Some(value));
            nodes.retain(|n| {
                if matches_id {
                    n.id == Some(value)
                } else {
                    n.name == value
                }
            });
            ensure!(
                !nodes.is_empty(),
                "Unknown node. Use show nodes to list the captures."
            );
            ensure!(
                nodes.len() == 1,
                "Ambiguous node name. Select an exact node ID."
            );
        }
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(nodes)
    }

    pub(crate) fn memory_node(
        &self,
        node: Option<&str>,
        required_table: &str,
    ) -> Result<(String, Option<String>, &Connection)> {
        let mut nodes = self.memory_nodes(node)?;
        ensure!(
            nodes.len() == 1,
            "Select --node before reading an address or input in a cluster result."
        );
        let selected = nodes.pop().context("No stored node")?;
        selected.require(required_table)?;
        Ok((selected.name, selected.id.map(str::to_owned), selected.db))
    }

    fn memory_node_v(
        &self,
        node: Option<&str>,
        required_table: &str,
    ) -> Result<(String, Option<String>, &Connection, bool)> {
        let mut nodes = self.memory_nodes(node)?;
        ensure!(
            nodes.len() == 1,
            "Select --node before reading an address or input in a cluster result."
        );
        let selected = nodes.pop().context("No stored node")?;
        selected.require(required_table)?;
        let is_v12 = selected.caps.user_version >= 12;
        Ok((
            selected.name,
            selected.id.map(str::to_owned),
            selected.db,
            is_v12,
        ))
    }

    /// List saved address spaces. Input IDs are local to a captured node.
    pub fn memory_sources(&self, filter: &QueryFilter) -> Result<Vec<Value>> {
        let nodes = self.memory_nodes(filter.node.as_deref())?;
        let mut offset = filter.offset;
        let limit = filter.effective_limit();
        let mut out = Vec::new();
        for n in nodes {
            n.require("memory_sources")?;
            let target = filter.target_id.as_deref().map(|s| {
                n.id.and_then(|id| s.strip_prefix(id)?.strip_prefix(':'))
                    .unwrap_or(s)
            });
            let is_v12 = n.caps.user_version >= 12;
            let nid = if is_v12 {
                Some(v12_node_id(n.db, n.id)?)
            } else {
                None
            };
            let reg_filter = if is_v12 {
                "AND r.region_kind!='elf_pt_note'"
            } else {
                ""
            };
            let criteria = "FROM memory_sources s JOIN inputs i USING(input_id)
                WHERE (?1 IS NULL OR s.target_id=?1)
                AND ((?2 IS NULL AND ?3 IS NULL) OR EXISTS (
                    SELECT 1 FROM processes p WHERE p.target_id=s.target_id
                    AND (?2 IS NULL OR p.host_pid=?2) AND (?3 IS NULL OR ?3 IN
                        (p.pod_uid,p.pod_name,p.pod_namespace,p.pod_namespace||'/'||p.pod_name))))";
            let args = params![target, filter.pid, filter.pod];
            if offset > 0 {
                let count: usize =
                    n.db.query_row(&format!("SELECT count(*) {criteria}"), args, |r| r.get(0))?;
                if offset >= count {
                    offset -= count;
                    continue;
                }
            }
            if is_v12 {
                let sql = format!(
                    "SELECT i.input_id,i.address_space,i.target_id,i.inventory_status,i.inventory_detail,
                        i.input_kind,i.size_bytes,
                        (SELECT count(*) FROM main.memory_regions r WHERE r.node_id=i.node_id AND r.input_id=i.input_id {reg_filter}),
                        i.capture_started_ns,i.capture_ended_ns
                     FROM main.inputs i
                     WHERE i.node_id=?1 AND i.address_space IS NOT NULL
                       AND (?2 IS NULL OR i.target_id=?2)
                       AND ((?3 IS NULL AND ?4 IS NULL) OR EXISTS (
                            SELECT 1 FROM main.processes p WHERE p.node_id=i.node_id AND p.target_id=i.target_id
                            AND (?3 IS NULL OR p.host_pid=?3) AND (?4 IS NULL OR ?4 IN
                                (p.pod_uid,p.pod_name,p.pod_namespace,p.pod_namespace||'/'||p.pod_name))))
                     ORDER BY i.input_id LIMIT ?5 OFFSET ?6"
                );
                let mut stmt = n.db.prepare(&sql)?;
                let rows = stmt.query_map(
                    params![nid.as_deref(), target, filter.pid, filter.pod, page_arg(limit - out.len()), page_arg(offset)],
                    |r| {
                        Ok(json!({
                            "node": n.name, "node_id": n.id, "input_id": r.get::<_, String>(0)?,
                            "address_space": r.get::<_, String>(1)?, "target_id": r.get::<_, Option<String>>(2)?,
                            "status": r.get::<_, String>(3)?, "detail": r.get::<_, Option<String>>(4)?,
                            "input_kind": r.get::<_, String>(5)?, "input_size": r.get::<_, u64>(6)?,
                            "regions": r.get::<_, u64>(7)?,
                            "capture_started_ns": r.get::<_, Option<i64>>(8)?,
                            "capture_ended_ns": r.get::<_, Option<i64>>(9)?
                        }))
                    },
                )?;
                for row in rows {
                    out.push(row?);
                }
            } else {
                let sql = format!("SELECT s.input_id,s.address_space,s.target_id,s.inventory_status,s.detail,
                    i.input_kind,i.size_bytes,(SELECT count(*) FROM memory_regions r WHERE r.input_id=s.input_id)
                    {criteria} ORDER BY s.input_id LIMIT ?4 OFFSET ?5");
                let mut stmt = n.db.prepare(&sql)?;
                let rows = stmt.query_map(params![target,filter.pid,filter.pod,page_arg(limit-out.len()),page_arg(offset)], |r| {
                    Ok(json!({"node":n.name, "node_id":n.id, "input_id":r.get::<_,String>(0)?,
                        "address_space":r.get::<_,String>(1)?, "target_id":r.get::<_,Option<String>>(2)?,
                        "status":r.get::<_,String>(3)?, "detail":r.get::<_,Option<String>>(4)?,
                        "input_kind":r.get::<_,String>(5)?, "input_size":r.get::<_,u64>(6)?, "regions":r.get::<_,u64>(7)?}))
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
            offset = 0;
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }

    /// List declared regions, including ones for which no bytes were collected.
    pub fn memory_regions(
        &self,
        node: Option<&str>,
        input: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db, is_v12) = self.memory_node_v(node, "memory_regions")?;
        let source = source_state(db, input)?;
        if is_v12 {
            let nid = v12_node_id(db, id.as_deref())?;
            let mut stmt = db.prepare(
                "SELECT region_index,start_address,byte_length,file_offset,file_size,flags,region_kind
                 FROM main.memory_regions
                 WHERE node_id=?1 AND input_id=?2 AND region_kind!='elf_pt_note'
                 ORDER BY start_address,region_index LIMIT ?3 OFFSET ?4",
            )?;
            let result = stmt
                .query_map(params![nid, input, page_arg(limit), page_arg(offset)], |r| {
                    Ok(json!({
                        "node": name, "node_id": id, "input_id": input,
                        "address_space": source.0, "source_status": source.1,
                        "region": r.get::<_, u64>(0)?, "address": format!("0x{}", r.get::<_, String>(1)?),
                        "length": r.get::<_, u64>(2)?, "source_offset": r.get::<_, Option<u64>>(3)?,
                        "file_size": r.get::<_, Option<u64>>(4)?, "flags": r.get::<_, Option<u64>>(5)?,
                        "kind": r.get::<_, String>(6)?
                    }))
                })?
                .collect::<rusqlite::Result<_>>()?;
            return Ok(result);
        }
        let mut stmt=db.prepare("SELECT region_index,start_address,byte_length,file_offset,file_size,flags,region_kind
            FROM memory_regions WHERE input_id=?1 ORDER BY start_address,region_index LIMIT ?2 OFFSET ?3")?;
        let result = stmt.query_map(params![input,page_arg(limit),page_arg(offset)], |r|Ok(json!({
            "node":name,"node_id":id,"input_id":input,"address_space":source.0,"source_status":source.1,
            "region":r.get::<_,u64>(0)?, "address":format!("0x{}",r.get::<_,String>(1)?),
            "length":r.get::<_,u64>(2)?, "source_offset":r.get::<_,Option<u64>>(3)?,
            "file_size":r.get::<_,Option<u64>>(4)?, "flags":r.get::<_,Option<u64>>(5)?, "kind":r.get::<_,String>(6)?
        })))?.collect::<rusqlite::Result<_>>()?;
        Ok(result)
    }

    /// List omissions reported by the collector or by the byte inventory.
    pub fn memory_gaps(
        &self,
        node: Option<&str>,
        input: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db, is_v12) = self.memory_node_v(node, "memory_manifest_gaps")?;
        let (space, status, _) = source_state(db, input)?;
        let mut stmt = if is_v12 {
            let nid = v12_node_id(db, id.as_deref())?;
            let mut s = db.prepare(
                "SELECT * FROM (
                    SELECT g.start_address AS start,0 AS relative,g.byte_length,g.status,'manifest' AS origin,
                        NULL AS region,g.manifest_input_id,g.entry_index,g.reason,g.errno
                    FROM main.memory_manifest_gaps g WHERE g.node_id=?4 AND g.input_id=?1
                    UNION ALL
                    SELECT r.start_address,e.relative_offset,e.byte_length,e.status,'region',e.region_index,NULL,NULL,NULL,NULL
                    FROM main.memory_extents e
                    JOIN main.memory_regions r ON r.node_id=e.node_id AND r.input_id=e.input_id AND r.region_index=e.region_index
                    WHERE e.node_id=?4 AND e.input_id=?1 AND r.region_kind!='elf_pt_note' AND e.status NOT IN ('stored','zero'))
                 ORDER BY start,relative,origin,region,manifest_input_id,entry_index LIMIT ?2 OFFSET ?3",
            )?;
            let mut rows = s.query(params![input, page_arg(limit), page_arg(offset), nid])?;
            let mut data = Vec::new();
            while let Some(r) = rows.next()? {
                let base = u64::from_str_radix(r.get_ref(0)?.as_str()?, 16)?;
                let address = base
                    .checked_add(r.get(1)?)
                    .context("Invalid recorded gap location")?;
                data.push(json!({"node":name,"node_id":id,"input_id":input,"address_space":space,"source_status":status,
                    "address":format!("{address:#x}"),"length":r.get::<_,u64>(2)?,"status":r.get::<_,String>(3)?,
                    "origin":r.get::<_,String>(4)?,"region":r.get::<_,Option<u64>>(5)?,"manifest_input_id":r.get::<_,Option<String>>(6)?,
                    "entry_index":r.get::<_,Option<u64>>(7)?,"reason":r.get::<_,Option<String>>(8)?,"errno":r.get::<_,Option<i64>>(9)?}));
            }
            return Ok(data);
        } else {
            db.prepare("SELECT * FROM (
                SELECT g.start_address AS start,0 AS relative,g.byte_length,g.status,'manifest' AS origin,
                    NULL AS region,g.manifest_input_id,g.entry_index,g.reason,g.errno
                FROM memory_manifest_gaps g WHERE g.input_id=?1
                UNION ALL
                SELECT r.start_address,e.relative_offset,e.byte_length,e.status,'region',e.region_index,NULL,NULL,NULL,NULL
                FROM memory_extents e JOIN memory_regions r USING(input_id,region_index)
                WHERE e.input_id=?1 AND e.status NOT IN ('stored','zero'))
                ORDER BY start,relative,origin,region,manifest_input_id,entry_index LIMIT ?2 OFFSET ?3")?
        };
        let mut rows = stmt.query(params![input, page_arg(limit), page_arg(offset)])?;
        let mut data = Vec::new();
        while let Some(r) = rows.next()? {
            let base = u64::from_str_radix(r.get_ref(0)?.as_str()?, 16)?;
            let address = base
                .checked_add(r.get(1)?)
                .context("Invalid recorded gap location")?;
            data.push(json!({"node":name,"node_id":id,"input_id":input,"address_space":space,"source_status":status,
                "address":format!("{address:#x}"),"length":r.get::<_,u64>(2)?,"status":r.get::<_,String>(3)?,
                "origin":r.get::<_,String>(4)?,"region":r.get::<_,Option<u64>>(5)?,"manifest_input_id":r.get::<_,Option<String>>(6)?,
                "entry_index":r.get::<_,Option<u64>>(7)?,"reason":r.get::<_,Option<String>>(8)?,"errno":r.get::<_,Option<i64>>(9)?}));
        }
        Ok(data)
    }

    /// Read a bounded address window. Explicit gaps and genuine zero bytes remain distinct.
    pub fn memory_bytes(
        &self,
        node: Option<&str>,
        input: &str,
        region: Option<u64>,
        address: u64,
        length: usize,
    ) -> Result<Value> {
        ensure!(
            (1..=MAX_MEMORY_READ_BYTES).contains(&length),
            "Length must be between 1 and {MAX_MEMORY_READ_BYTES} bytes"
        );
        let last = address
            .checked_add((length - 1) as u64)
            .context("Address window exceeds the address space")?;
        let (name, id, db, is_v12) = self.memory_node_v(node, "memory_extents")?;
        let nid = if is_v12 {
            Some(v12_node_id(db, id.as_deref())?)
        } else {
            None
        };
        let (space, status, detail) = source_state(db, input)?;
        let regions = matching_regions(db, nid.as_deref(), input, &space, region, address, last)?;
        let outside = if region.is_some() {
            "outside_selected_region"
        } else {
            "outside_indexed_regions"
        };
        let mut cursor = 0;
        let mut chunks = Vec::new();
        for (index, start, size) in regions {
            if size == 0 {
                continue;
            }
            let end = start
                .checked_add(size - 1)
                .context("Invalid region end in database")?;
            if end < address || start > last {
                continue;
            }
            let first_byte = start.max(address);
            let final_byte = end.min(last);
            let begin = (first_byte - address) as usize;
            ensure!(begin>=cursor,"Overlapping memory regions at this address. Select --region from the input's range listing.");
            if begin > cursor {
                chunks.push(gap(address + cursor as u64, begin - cursor, None, outside));
            }
            read_region(
                (db, nid.as_deref()),
                input,
                index,
                start,
                first_byte..=final_byte,
                &mut chunks,
            )?;
            cursor = (final_byte - address) as usize + 1;
        }
        if cursor < length {
            chunks.push(gap(address + cursor as u64, length - cursor, None, outside));
        }
        Ok(
            json!({"node":name,"node_id":id,"input_id":input,"address_space":space,
            "source_status":status,"source_detail":detail,"address":format!("{address:#x}"),"length":length,"chunks":chunks}),
        )
    }

    /// Discover typed root objects with saved layout fields. Pass type and address to structure_fields.
    pub fn memory_structures(
        &self,
        node: Option<&str>,
        type_name: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let mut nodes = self.memory_nodes(node)?;
        ensure!(
            nodes.len() == 1,
            "Select --node before reading an address or input in a cluster result."
        );
        let selected = nodes.pop().context("No stored node")?;
        if selected.caps.user_version >= 12 {
            selected.require("kernel_structures")?;
            let nid = v12_node_id(selected.db, selected.id)?;
            let mut stmt = selected.db.prepare(
                "SELECT s.type_key, s.address_be, l.size_bits, s.available_bytes
                 FROM main.kernel_structures s
                 JOIN main.kernel_type_layouts l ON l.node_id=s.node_id AND l.layout_id=s.layout_id
                 WHERE s.node_id=?1 AND (?2 IS NULL OR s.type_key=?2)
                 ORDER BY s.type_key, s.address_be
                 LIMIT ?3 OFFSET ?4",
            )?;
            let rows = stmt
                .query_map(
                    params![nid, type_name, page_arg(limit), page_arg(offset)],
                    |r| {
                        Ok(json!({
                            "node": selected.name, "node_id": selected.id,
                            "type": r.get::<_, String>(0)?,
                            "address": format!("{:#x}", u64::from_be_bytes(r.get(1)?)),
                            "size_bits": r.get::<_, Option<u64>>(2)?,
                            "available_bytes": r.get::<_, u64>(3)?
                        }))
                    },
                )?
                .collect::<rusqlite::Result<_>>()?;
            return Ok(rows);
        }
        selected.require("decoded_structure_fields")?;
        let (name, id, db) = (selected.name, selected.id.map(str::to_owned), selected.db);
        let mut stmt=db.prepare("SELECT t.type_key,o.address_be,t.size_bits,d.available_bytes FROM current_fact f
            JOIN structure_obs o USING(fact_id) JOIN type_layout t USING(layout_id) JOIN decoded_structure_fields d USING(fact_id)
            WHERE o.address_space='kernel_virtual' AND o.owner_key='kernel' AND (?1 IS NULL OR t.type_key=?1)
            ORDER BY t.type_key,o.address_be,o.fact_id LIMIT ?2 OFFSET ?3")?;
        let rows=stmt.query_map(params![type_name,page_arg(limit),page_arg(offset)],|r|Ok(json!({
            "node":name,"node_id":id,"type":r.get::<_,String>(0)?, "address":format!("{:#x}",u64::from_be_bytes(r.get(1)?)),
            "size_bits":r.get::<_,Option<u64>>(2)?, "available_bytes":r.get::<_,u64>(3)?
        })))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Read fields reached through kernel pointers, including address and LiME file provenance.
    pub fn memory_fields(
        &self,
        node: Option<&str>,
        type_name: Option<&str>,
        address: Option<u64>,
        member: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        let (name, id, db, is_v12) = self.memory_node_v(node, "kernel_field_reads")?;
        if is_v12 {
            let nid = v12_node_id(db, id.as_deref())?;
            let mut conditions = vec!["node_id=?"];
            let address = address.map(|a| format!("{a:016x}"));
            let mut args: Vec<&dyn rusqlite::ToSql> = vec![&nid];
            if let Some(ref t) = type_name {
                conditions.push("owner_type=?");
                args.push(t);
            }
            if let Some(ref a) = address {
                conditions.push("owner_address=?");
                args.push(a);
            }
            if let Some(ref m) = member {
                conditions.push("member=?");
                args.push(m);
            }
            let clause = format!("WHERE {}", conditions.join(" AND "));
            let limit = page_arg(limit);
            let offset = page_arg(offset);
            args.extend([&limit as &dyn rusqlite::ToSql, &offset]);
            let mut fields = db.prepare(&format!(
                "SELECT owner_type,owner_address,member,status,field_address,bit_offset,bit_width,
                 value_kind,value_text,inline_bytes,target_type,target_address,detail
                 FROM main.kernel_field_reads {clause}
                 ORDER BY owner_type,owner_address,member LIMIT ? OFFSET ?"
            ))?;
            let mut spans = db.prepare(
                "SELECT relative_offset,physical_address,source_offset,byte_length
                 FROM main.kernel_field_spans
                 WHERE node_id=?1 AND owner_type=?2 AND owner_address=?3 AND member=?4
                 ORDER BY relative_offset",
            )?;
            let mut rows = fields.query(args.as_slice())?;
            let mut data = Vec::new();
            while let Some(r) = rows.next()? {
                let ty: String = r.get(0)?;
                let at: String = r.get(1)?;
                let mbr: String = r.get(2)?;
                let parts = spans
                    .query_map(params![nid, ty, at, mbr], |s| {
                        Ok(json!({
                            "offset": s.get::<_, u64>(0)?,
                            "physical_address": format!("0x{}", s.get::<_, String>(1)?),
                            "source_offset": s.get::<_, u64>(2)?,
                            "length": s.get::<_, u64>(3)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                data.push(json!({
                    "node": name, "node_id": id, "input_id": "lime:primary",
                    "type": ty, "address": format!("0x{at}"), "member": mbr,
                    "status": r.get::<_, String>(3)?,
                    "field_address": r.get::<_, Option<String>>(4)?.map(|v| format!("0x{v}")),
                    "bit_offset": r.get::<_, Option<u64>>(5)?, "bit_width": r.get::<_, Option<u64>>(6)?,
                    "value_kind": r.get::<_, Option<String>>(7)?, "value": r.get::<_, Option<String>>(8)?,
                    "bytes_hex": r.get::<_, Option<Vec<u8>>>(9)?.map(hex::encode),
                    "target_type": r.get::<_, Option<String>>(10)?,
                    "target_address": r.get::<_, Option<String>>(11)?.map(|v| format!("0x{v}")),
                    "detail": r.get::<_, Option<String>>(12)?, "spans": parts
                }));
            }
            return Ok(data);
        }
        let mut conditions = Vec::new();
        let address = address.map(|a| format!("{a:016x}"));
        let mut args: Vec<&dyn rusqlite::ToSql> = Vec::new();
        if let Some(ref t) = type_name {
            conditions.push("owner_type=?");
            args.push(t);
        }
        if let Some(ref a) = address {
            conditions.push("owner_address=?");
            args.push(a);
        }
        if let Some(ref m) = member {
            conditions.push("member=?");
            args.push(m);
        }
        let clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };
        let limit = page_arg(limit);
        let offset = page_arg(offset);
        args.extend([&limit as &dyn rusqlite::ToSql, &offset]);
        let mut fields=db.prepare(&format!("SELECT owner_type,owner_address,member,status,field_address,bit_offset,bit_width,
            value_kind,value_text,inline_bytes,target_type,target_address,detail FROM kernel_field_reads {clause}
            ORDER BY owner_type,owner_address,member LIMIT ? OFFSET ?"))?;
        let mut spans=db.prepare("SELECT relative_offset,physical_address,source_offset,byte_length FROM kernel_field_spans
            WHERE owner_type=? AND owner_address=? AND member=? ORDER BY relative_offset")?;
        let mut rows = fields.query(args.as_slice())?;
        let mut data = Vec::new();
        while let Some(r) = rows.next()? {
            let ty: String = r.get(0)?;
            let at: String = r.get(1)?;
            let member: String = r.get(2)?;
            let parts=spans.query_map(params![ty,at,member],|s|Ok(json!({"offset":s.get::<_,u64>(0)?,
                "physical_address":format!("0x{}",s.get::<_,String>(1)?), "source_offset":s.get::<_,u64>(2)?,"length":s.get::<_,u64>(3)?})))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            data.push(json!({"node":name,"node_id":id,"input_id":"lime:primary","type":ty,"address":format!("0x{at}"),"member":member,
                "status":r.get::<_,String>(3)?,"field_address":r.get::<_,Option<String>>(4)?.map(|v|format!("0x{v}")),
                "bit_offset":r.get::<_,Option<u64>>(5)?,"bit_width":r.get::<_,Option<u64>>(6)?,
                "value_kind":r.get::<_,Option<String>>(7)?,"value":r.get::<_,Option<String>>(8)?,
                "bytes_hex":r.get::<_,Option<Vec<u8>>>(9)?.map(hex::encode),"target_type":r.get::<_,Option<String>>(10)?,
                "target_address":r.get::<_,Option<String>>(11)?.map(|v|format!("0x{v}")),"detail":r.get::<_,Option<String>>(12)?,"spans":parts}));
        }
        Ok(data)
    }
}

fn source_state(db: &Connection, input: &str) -> Result<(String, String, Option<String>)> {
    db.query_row(
        "SELECT address_space,inventory_status,detail FROM memory_sources WHERE input_id=?",
        [input],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()?
    .context("Unknown memory input. Run show memory to list inputs.")
}

type Region = (u64, u64, u64);
fn read_region_row(row: &Row<'_>) -> rusqlite::Result<(u64, String, u64)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
}

fn matching_regions(
    db: &Connection,
    v12_node: Option<&str>,
    input: &str,
    space: &str,
    region: Option<u64>,
    first: u64,
    last: u64,
) -> Result<Vec<Region>> {
    let lower = format!("{first:016x}");
    let upper = format!("{last:016x}");
    if let Some(nid) = v12_node {
        if let Some(index) = region {
            let (_, start, length) = db
                .query_row(
                    "SELECT region_index,start_address,byte_length FROM main.memory_regions
                     WHERE node_id=?1 AND input_id=?2 AND region_index=?3 AND region_kind!='elf_pt_note'",
                    params![nid, input, index],
                    read_region_row,
                )
                .optional()?
                .context("Unknown region for this input")?;
            return Ok(vec![(index, u64::from_str_radix(&start, 16)?, length)]);
        }
        let mut stmt = db.prepare(
            "SELECT region_index,start_address,byte_length FROM main.memory_regions
             WHERE node_id=?1 AND input_id=?2 AND region_kind!='elf_pt_note'
               AND start_address <= ?3 AND end_address >= ?4 AND byte_length > 0
             ORDER BY start_address,region_index",
        )?;
        let mut regions = Vec::new();
        for row in stmt.query_map(params![nid, input, upper, lower], read_region_row)? {
            let (index, start, size) = row?;
            regions.push((index, u64::from_str_radix(&start, 16)?, size));
        }
        return Ok(regions);
    }
    if let Some(index) = region {
        let (_,start,length)=db.query_row("SELECT region_index,start_address,byte_length FROM memory_regions WHERE input_id=? AND region_index=?",
            params![input,index],read_region_row).optional()?.context("Unknown region for this input")?;
        return Ok(vec![(index, u64::from_str_radix(&start, 16)?, length)]);
    }
    // Kernel physical ranges are validated as disjoint. ELF mappings can overlap.
    let low = if space == "physical" {
        db.query_row("SELECT start_address FROM memory_regions WHERE input_id=? AND start_address<=? ORDER BY start_address DESC LIMIT 1",
            params![input,lower],|r|r.get(0)).optional()?.unwrap_or(lower)
    } else {
        let longest: u64 = db.query_row(
            "SELECT coalesce(max(byte_length),0) FROM memory_regions WHERE input_id=?",
            [input],
            |r| r.get(0),
        )?;
        format!("{:016x}", first.saturating_sub(longest.saturating_sub(1)))
    };
    let mut stmt = db.prepare(
        "SELECT region_index,start_address,byte_length FROM memory_regions
        WHERE input_id=? AND start_address BETWEEN ? AND ? ORDER BY start_address,region_index",
    )?;
    let mut regions = Vec::new();
    for row in stmt.query_map(params![input, low, upper], read_region_row)? {
        let (index, start, size) = row?;
        regions.push((index, u64::from_str_radix(&start, 16)?, size));
    }
    Ok(regions)
}

fn gap(address: u64, length: usize, region: Option<u64>, status: &str) -> Value {
    json!({"address":format!("{address:#x}"),"length":length,"region":region,"status":status,"bytes_hex":null,"source_offset":null})
}

fn read_region(
    (db, v12_node): (&Connection, Option<&str>),
    input: &str,
    region: u64,
    base: u64,
    span: std::ops::RangeInclusive<u64>,
    out: &mut Vec<Value>,
) -> Result<()> {
    let first = *span.start();
    let last = *span.end();
    let begin = first - base;
    let end = last - base;
    if let Some(nid) = v12_node {
        let mut stmt = db.prepare_cached(
            "SELECT relative_offset,byte_length,status,encoding,source_offset,
                CASE WHEN encoding='raw' AND status='stored'
                     THEN substr(data,max(0,?4-relative_offset)+1,min(byte_length,?5-relative_offset+1)-max(0,?4-relative_offset))
                     ELSE data END
             FROM main.memory_extents
             WHERE node_id=?1 AND input_id=?2 AND region_index=?3 AND relative_offset BETWEEN
               coalesce((SELECT max(relative_offset) FROM main.memory_extents WHERE node_id=?1 AND input_id=?2 AND region_index=?3 AND relative_offset<=?4), ?4)
               AND ?5
             ORDER BY relative_offset",
        )?;
        let mut rows = stmt.query(params![nid, input, region, begin, end])?;
        let mut cursor = begin;
        while let Some(r) = rows.next()? {
            let start: u64 = r.get(0)?;
            let length: u64 = r.get(1)?;
            let finish = start
                .checked_add(length)
                .context("Invalid inventory extent length")?
                .min(end + 1);
            let offset = start.max(begin);
            if finish <= offset {
                continue;
            }
            ensure!(
                offset >= cursor,
                "Stored memory extents overlap within one region"
            );
            if offset > cursor {
                out.push(gap(
                    base + cursor,
                    (offset - cursor) as usize,
                    Some(region),
                    "unindexed",
                ));
            }
            let size = usize::try_from(finish - offset)?;
            let status: String = r.get(2)?;
            let enc: String = r.get(3)?;
            let bytes = match status.as_str() {
                "stored" => {
                    let blob = r.get_ref(5)?.as_blob()?;
                    if enc == "raw" {
                        ensure!(blob.len() == size, "Invalid stored memory extent payload");
                        Some(hex::encode(blob))
                    } else {
                        let decoded = crate::result_store::unpack_payload(
                            &enc,
                            usize::try_from(length)?,
                            blob,
                        )?;
                        let s = (offset - start) as usize;
                        let e = s + size;
                        ensure!(e <= decoded.len(), "Invalid stored memory extent payload");
                        Some(hex::encode(&decoded[s..e]))
                    }
                }
                "zero" => Some("00".repeat(size)),
                _ => None,
            };
            let source_offset = r
                .get::<_, Option<u64>>(4)?
                .map(|n| {
                    n.checked_add(offset - start)
                        .context("Invalid source offset")
                })
                .transpose()?;
            out.push(json!({
                "address": format!("{:#x}", base + offset),
                "length": size,
                "region": region,
                "status": status,
                "bytes_hex": bytes,
                "source_offset": source_offset
            }));
            cursor = finish;
        }
        if cursor <= end {
            out.push(gap(
                base + cursor,
                (end + 1 - cursor) as usize,
                Some(region),
                "unindexed",
            ));
        }
        return Ok(());
    }
    let mut stmt=db.prepare_cached("SELECT relative_offset,byte_length,status,source_offset,
        substr(data,max(0,?3-relative_offset)+1,min(byte_length,?4-relative_offset+1)-max(0,?3-relative_offset))
        FROM memory_extents WHERE input_id=?1 AND region_index=?2 AND relative_offset BETWEEN
        coalesce((SELECT max(relative_offset) FROM memory_extents WHERE input_id=?1 AND region_index=?2 AND relative_offset<=?3),?3)
        AND ?4 ORDER BY relative_offset")?;
    let mut rows = stmt.query(params![input, region, begin, end])?;
    let mut cursor = begin;
    while let Some(r) = rows.next()? {
        let start: u64 = r.get(0)?;
        let length: u64 = r.get(1)?;
        let finish = start
            .checked_add(length)
            .context("Invalid inventory extent length")?
            .min(end + 1);
        let offset = start.max(begin);
        if finish <= offset {
            continue;
        }
        ensure!(
            offset >= cursor,
            "Stored memory extents overlap within one region"
        );
        if offset > cursor {
            out.push(gap(
                base + cursor,
                (offset - cursor) as usize,
                Some(region),
                "unindexed",
            ));
        }
        let size = usize::try_from(finish - offset)?;
        let status: String = r.get(2)?;
        let bytes = match status.as_str() {
            "stored" => {
                let data: Vec<u8> = r.get(4)?;
                ensure!(data.len() == size, "Invalid stored memory extent payload");
                Some(hex::encode(data))
            }
            "zero" => Some("00".repeat(size)),
            _ => None,
        };
        let source_offset = r
            .get::<_, Option<u64>>(3)?
            .map(|n| {
                n.checked_add(offset - start)
                    .context("Invalid source offset")
            })
            .transpose()?;
        out.push(json!({"address":format!("{:#x}",base+offset),"length":size,"region":region,"status":status,
            "bytes_hex":bytes,"source_offset":source_offset}));
        cursor = finish;
    }
    if cursor <= end {
        out.push(gap(
            base + cursor,
            (end + 1 - cursor) as usize,
            Some(region),
            "unindexed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result_store::merge_node;
    use crate::writer::create_catalog;
    use std::fs;

    #[test]
    fn merged_inventory_is_readable_after_copying_only_the_database() -> Result<()> {
        let cluster = tempfile::tempdir()?;
        let mut db = create_catalog(cluster.path(), false)?;
        let copy = tempfile::tempdir()?;
        for (slug, byte) in [("first", 0xaau8), ("second", 0xbbu8)] {
            let source = tempfile::tempdir()?;
            let node = create_catalog(source.path(), false)?;
            node.execute_batch("INSERT INTO analysis_runs(run_id,started_at,overall_status,boot_id,node_name) VALUES('r','now','complete','boot','worker');
                INSERT INTO inputs(input_id,run_id,input_kind,file_path,sha256,size_bytes,capture_status) VALUES('lime:primary','r','kernel_lime','no-dump','',1,'complete');
                INSERT INTO memory_sources VALUES('lime:primary','physical',NULL,'complete',NULL);
                INSERT INTO memory_regions VALUES('lime:primary',1,'000000000000ffff',1,32,1,NULL,'lime_selected');")?;
            node.execute(
                "INSERT INTO memory_extents VALUES('lime:primary',1,0,1,'stored',32,?)",
                params![&[byte][..]],
            )?;
            drop(node);
            db.execute(
                "INSERT INTO capture_nodes(node_id,node_name,sub_output_dir) VALUES(?,'worker',?)",
                params![slug, format!("nodes/{slug}")],
            )?;
            merge_node(&mut db, slug, source.path())?;
        }
        db.execute(
            "INSERT OR REPLACE INTO storage_state(key,value) VALUES('view_state','complete')",
            [],
        )?;
        drop(db);
        fs::copy(
            cluster.path().join("analysis.db"),
            copy.path().join("analysis.db"),
        )?;
        let reader = AnalysisReader::open(copy.path())?;
        assert_eq!(reader.memory_sources(&QueryFilter::default())?.len(), 2);
        for (slug, expected) in [("first", "aa"), ("second", "bb")] {
            let view = reader.memory_bytes(Some(slug), "lime:primary", None, 0xffff, 1)?;
            assert_eq!(view["chunks"][0]["bytes_hex"], expected);
        }
        assert!(reader
            .memory_regions(Some("worker"), "lime:primary", 0, 1)
            .is_err());
        Ok(())
    }
}
