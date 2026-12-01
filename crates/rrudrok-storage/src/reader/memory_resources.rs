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
        let v12_skew = self
            .caps
            .has_col("memory_resource_files", "capture_time_relation");
        let extra_cols = if v12_skew {
            ",f.capture_time_relation,f.capture_skew_ns,f.core_started_ns,f.core_ended_ns,f.lime_started_ns,f.lime_ended_ns"
        } else {
            ""
        };
        let sql=format!("SELECT f.fd_row_id,f.fd_number,k.process_key,p.host_pid,p.target_id,p.pod_uid,k.file_address,k.path,k.kind,
            f.status,f.target_type,f.target_address,f.f_op_symbol,k.binding_pointer,k.detail_file,f.resource_id,f.file_key{extra_cols}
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
            let mut item = json!({"node":node_name,"node_id":node_id,"input_id":input,"fd":r.get::<_,i64>(1)?,"process_key":r.get::<_,String>(2)?,
                "host_pid":r.get::<_,i64>(3)?,"target_id":r.get::<_,String>(4)?,"pod_uid":r.get::<_,Option<String>>(5)?,
                "file_address":r.get::<_,String>(6)?,"path":r.get::<_,Option<String>>(7)?,"kind":r.get::<_,Option<String>>(8)?,
                "status":r.get::<_,String>(9)?,"target_type":target,"target_address":va,"f_op_symbol":r.get::<_,Option<String>>(12)?,
                "fd_locator":{"record":r.get::<_,String>(14)?,"pointer":r.get::<_,String>(13)?},"resource_id":r.get::<_,Option<String>>(15)?,
                "file_fields":fields(db,"file",&r.get::<_,String>(16)?)?,"fields":properties,"go_objects":objects});
            if v12_skew {
                item["capture_time_relation"] = json!(r.get::<_, String>(17)?);
                item["capture_skew_ns"] = json!(r.get::<_, Option<i64>>(18)?);
                item["core_started_ns"] = json!(r.get::<_, Option<i64>>(19)?);
                item["core_ended_ns"] = json!(r.get::<_, Option<i64>>(20)?);
                item["lime_started_ns"] = json!(r.get::<_, Option<i64>>(21)?);
                item["lime_ended_ns"] = json!(r.get::<_, Option<i64>>(22)?);
            }
            out.push(item);
        }
        Ok(out)
    }

    /// List kernel socket packet filter inventories (`sk_filter` -> `bpf_prog` -> `orig_prog` -> cBPF bytecode) with owner provenance.
    pub fn memory_socket_filters(
        &self,
        node: Option<&str>,
        presence: Option<&str>,
        kind: Option<&str>,
        pid: Option<i64>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Value>> {
        ensure!(
            self.caps.user_version >= 12 && self.caps.has_table("kernel_socket_filters"),
            "Socket filter inventory requires Schema v12. Re-analyze the capture into a new output directory."
        );
        let nodes = self.memory_nodes(node)?;
        let mut remaining_offset = offset;
        let mut out = Vec::new();
        for n in nodes {
            if out.len() >= limit {
                break;
            }
            let nid = match n.id {
                Some(id) => id.to_string(),
                None => n.db.query_row(
                    "SELECT node_id FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1",
                    [],
                    |r| r.get::<_, String>(0),
                )?,
            };
            let filter_sql = "
                FROM main.kernel_socket_filters f
                JOIN main.kernel_socket_entries s ON s.node_id = f.node_id AND s.id = f.socket_id
                WHERE f.node_id = ?1
                  AND (?2 IS NULL OR f.filter_presence = ?2)
                  AND (?3 IS NULL OR f.filter_kind = ?3)
                  AND (?4 IS NULL OR f.primary_host_pid = ?4 OR EXISTS(
                        SELECT 1 FROM main.socket_process_owners o
                        WHERE o.node_id = f.node_id AND o.socket_id = f.socket_id AND o.host_pid = ?4
                  ))";
            if remaining_offset > 0 {
                let cnt: usize = n.db.query_row(
                    &format!("SELECT count(*) {filter_sql}"),
                    params![nid, presence, kind, pid],
                    |r| r.get(0),
                )?;
                if remaining_offset >= cnt {
                    remaining_offset -= cnt;
                    continue;
                }
            }
            let page_limit = i64::try_from(limit - out.len()).unwrap_or(i64::MAX);
            let page_off = i64::try_from(remaining_offset).unwrap_or(i64::MAX);
            remaining_offset = 0;

            let sql = format!(
                "SELECT f.socket_id, f.sock_address, s.family, s.protocol, s.state, s.src_ip, s.src_port,
                        s.dst_ip, s.dst_port, f.sk_filter_status, f.filter_presence, f.sk_filter_address,
                        f.bpf_prog_address, f.filter_kind, f.prog_type, f.prog_id, f.prog_tag_hex,
                        f.jited, f.jited_len, f.converted_insn_len, f.orig_fprog_address, f.orig_insn_len,
                        f.orig_filter_address, f.orig_bytecode_byte_len, f.orig_bytecode_pa,
                        f.orig_bytecode_source_offset, f.orig_bytecode_hex, f.orig_bytecode_sha256,
                        f.bytecode_status, f.decoded_summary, f.owner_count, f.primary_process_key,
                        f.primary_host_pid, f.primary_fd, f.primary_pod_uid, f.interpretation_limit
                 {filter_sql}
                 ORDER BY CASE WHEN f.filter_presence='attached' THEN 0 ELSE 1 END, f.socket_id
                 LIMIT ?5 OFFSET ?6"
            );
            let mut stmt = n.db.prepare(&sql)?;
            let mut own_stmt = n.db.prepare_cached(
                "SELECT owner_key, process_key, host_pid, starttime_ticks, fd, pod_uid, ownership_kind, ownership_status, basis
                 FROM main.socket_process_owners
                 WHERE node_id=?1 AND socket_id=?2
                 ORDER BY CASE WHEN ownership_kind='fd_table' THEN 0 ELSE 1 END, host_pid, fd",
            )?;
            let mut rows = stmt.query(params![nid, presence, kind, pid, page_limit, page_off])?;
            while let Some(r) = rows.next()? {
                let sid: i64 = r.get(0)?;
                let owners = own_stmt
                    .query_map(params![nid, sid], |o| {
                        Ok(json!({
                            "owner_key": o.get::<_, String>(0)?,
                            "process_key": o.get::<_, Option<String>>(1)?,
                            "host_pid": o.get::<_, i64>(2)?,
                            "starttime_ticks": o.get::<_, Option<i64>>(3)?,
                            "fd": o.get::<_, Option<i64>>(4)?,
                            "pod_uid": o.get::<_, Option<String>>(5)?,
                            "ownership_kind": o.get::<_, String>(6)?,
                            "ownership_status": o.get::<_, String>(7)?,
                            "basis": o.get::<_, String>(8)?,
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                out.push(json!({
                    "node": n.name,
                    "node_id": n.id,
                    "socket_id": sid,
                    "sock_address": r.get::<_, String>(1)?,
                    "family": r.get::<_, Option<String>>(2)?,
                    "protocol": r.get::<_, Option<String>>(3)?,
                    "state": r.get::<_, Option<String>>(4)?,
                    "src_ip": r.get::<_, Option<String>>(5)?,
                    "src_port": r.get::<_, Option<i64>>(6)?,
                    "dst_ip": r.get::<_, Option<String>>(7)?,
                    "dst_port": r.get::<_, Option<i64>>(8)?,
                    "sk_filter_status": r.get::<_, String>(9)?,
                    "filter_presence": r.get::<_, String>(10)?,
                    "sk_filter_address": r.get::<_, Option<String>>(11)?,
                    "bpf_prog_address": r.get::<_, Option<String>>(12)?,
                    "filter_kind": r.get::<_, String>(13)?,
                    "prog_type": r.get::<_, Option<i64>>(14)?,
                    "prog_id": r.get::<_, Option<i64>>(15)?,
                    "prog_tag_hex": r.get::<_, Option<String>>(16)?,
                    "jited": r.get::<_, Option<i64>>(17)?,
                    "jited_len": r.get::<_, Option<i64>>(18)?,
                    "converted_insn_len": r.get::<_, Option<i64>>(19)?,
                    "orig_fprog_address": r.get::<_, Option<String>>(20)?,
                    "orig_insn_len": r.get::<_, Option<i64>>(21)?,
                    "orig_filter_address": r.get::<_, Option<String>>(22)?,
                    "orig_bytecode_byte_len": r.get::<_, Option<i64>>(23)?,
                    "orig_bytecode_pa": r.get::<_, Option<String>>(24)?,
                    "orig_bytecode_source_offset": r.get::<_, Option<i64>>(25)?,
                    "orig_bytecode_hex": r.get::<_, Option<String>>(26)?,
                    "orig_bytecode_sha256": r.get::<_, Option<String>>(27)?,
                    "bytecode_status": r.get::<_, String>(28)?,
                    "decoded_summary": r.get::<_, Option<String>>(29)?,
                    "owner_count": r.get::<_, i64>(30)?,
                    "primary_process_key": r.get::<_, Option<String>>(31)?,
                    "primary_host_pid": r.get::<_, Option<i64>>(32)?,
                    "primary_fd": r.get::<_, Option<i64>>(33)?,
                    "primary_pod_uid": r.get::<_, Option<String>>(34)?,
                    "interpretation_limit": r.get::<_, String>(35)?,
                    "owners": owners,
                }));
            }
        }
        Ok(out)
    }
}
