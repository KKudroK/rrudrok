use crate::reader::AnalysisReader;
use anyhow::{ensure, Context, Result};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

impl AnalysisReader {
    /// Resolve only within the named capture. A kernel virtual address can recur on another node.
    pub fn structure_fields(
        &self,
        node: Option<&str>,
        name: &str,
        address: u64,
        field: Option<&str>,
    ) -> Result<Value> {
        let uv: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if uv >= 12 {
            let db = if self.sub_nodes.is_empty() {
                &self.conn
            } else {
                self.memory_node(node, "kernel_structures")?.2
            };
            let nid: String = if self.sub_nodes.is_empty() {
                db.query_row(
                    "SELECT node_id FROM main.capture_nodes WHERE node_id != '__cluster__' ORDER BY node_id LIMIT 1",
                    [],
                    |r| r.get(0),
                )?
            } else {
                self.memory_node(node, "kernel_structures")?
                    .1
                    .context("Missing node_id")?
            };
            type StructRow = (
                i64,
                i64,
                String,
                String,
                Vec<u8>,
                Vec<u8>,
                String,
                String,
                String,
                Option<String>,
            );
            let row: StructRow = db
                .query_row(
                    "SELECT l.size_bits, s.available_bytes, l.byte_order, s.encoding, s.instance_bytes,
                            s.present_bits, s.source_fragments_json, l.members_json, c.node_name, c.boot_id
                     FROM main.kernel_structures s
                     JOIN main.kernel_type_layouts l ON l.node_id=s.node_id AND l.layout_id=s.layout_id
                     JOIN main.capture_nodes c ON c.node_id=s.node_id
                     WHERE s.node_id=?1 AND s.type_key=?2 AND s.address_be=?3",
                    params![nid, name, &address.to_be_bytes()[..]],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?)),
                )
                .optional()?
                .context("No stored structure at this address for the specified type")?;
            let (
                size_bits,
                available,
                _byte_order,
                enc,
                inst_blob,
                present_bits,
                proof_str,
                members_str,
                origin,
                boot,
            ) = row;
            if self.sub_nodes.is_empty() {
                ensure!(node.is_none_or(|n| n == origin || n == nid), "Unknown node");
            }
            let size = usize::try_from(size_bits / 8)?;
            let bytes = crate::result_store::unpack_payload(&enc, size, &inst_blob)?;
            let proof: Value = serde_json::from_str(&proof_str)?;
            let mut members: Vec<Value> = serde_json::from_str(&members_str)?;
            members.sort_by_key(|m| {
                (
                    m.get("bit_offset").and_then(Value::as_u64).unwrap_or(0),
                    m.get("member")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                )
            });
            let mut fields = Vec::new();
            for m in members {
                let mname = m.get("member").and_then(Value::as_str).unwrap_or("");
                if field.is_some_and(|want| want != mname) {
                    continue;
                }
                let offset = m.get("bit_offset").and_then(Value::as_u64).unwrap_or(0);
                let width = m.get("bit_width").and_then(Value::as_u64);
                let type_desc = m.get("type_desc").and_then(Value::as_str).unwrap_or("");
                let ty_json: Value = serde_json::from_str(type_desc)
                    .unwrap_or_else(|_| Value::String(type_desc.to_string()));
                let mut val = match width {
                    None => json!({"status": "unknown_width"}),
                    Some(bits) => {
                        let start_byte = (offset / 8) as usize;
                        let end_byte = ((offset + bits).div_ceil(8)) as usize;
                        let ok = end_byte <= bytes.len()
                            && (start_byte..end_byte).all(|b| {
                                present_bits
                                    .get(b >> 3)
                                    .is_some_and(|mask| (mask & (1u8 << (b & 7))) != 0)
                            });
                        if ok {
                            let raw = &bytes[start_byte..end_byte];
                            let mut fobj =
                                json!({"status": "available", "storage_hex": hex::encode(raw)});
                            if (1..=64).contains(&bits) {
                                let word = raw
                                    .iter()
                                    .enumerate()
                                    .fold(0u128, |v, (i, &b)| v | (u128::from(b) << (8 * i)));
                                fobj["unsigned_bits"] = json!(((word >> (offset % 8))
                                    & ((1u128 << bits) - 1))
                                    .to_string());
                            }
                            fobj
                        } else {
                            json!({"status": "read_error"})
                        }
                    }
                };
                val["member"] = json!(mname);
                val["type"] = ty_json;
                val["bit_offset"] = json!(offset);
                val["bit_width"] = json!(width);
                fields.push(val);
            }
            ensure!(
                field.is_none() || !fields.is_empty(),
                "Unknown structure member"
            );
            return Ok(json!({
                "node": origin,
                "boot_id": boot,
                "type": name,
                "address": format!("{address:#x}"),
                "size_bytes": size,
                "available_bytes": available,
                "source_fragments": proof,
                "fields": fields,
            }));
        }
        let db = if self.sub_nodes.is_empty() {
            &self.conn
        } else {
            self.memory_node(node, "decoded_structure_fields")?.2
        };
        let supported: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_list WHERE name='decoded_structure_fields')",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            supported,
            "No decoded kernel fields in this result. Run analyze in a new output directory."
        );
        let (id,layout,size,origin,boot):(i64,i64,usize,String,Option<String>)=db.query_row(
            "SELECT o.fact_id,o.layout_id,t.size_bits/8,c.node_key,c.boot_id FROM current_fact f
             JOIN structure_obs o USING(fact_id) JOIN type_layout t USING(layout_id) JOIN capture c ON c.capture_id=o.capture_id
             WHERE t.type_key=? AND o.address_be=? AND o.address_space='kernel_virtual' AND o.owner_key='kernel'",
            params![name,&address.to_be_bytes()[..]],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))
            .optional()?.context("No stored structure at this address for the specified type")?;
        if self.sub_nodes.is_empty() {
            ensure!(node.is_none_or(|n| n == origin), "Unknown node");
        }
        let (available,proof):(usize,String)=db.query_row("SELECT available_bytes,source_fragments_json FROM decoded_structure_fields WHERE fact_id=?",[id],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let proof: Value = serde_json::from_str(&proof)?;
        let mut stmt=db.prepare("SELECT m.member_key,m.type_name,m.bit_offset,m.bit_width,j.value
            FROM decoded_structure_fields d,json_each(d.field_values_json) j
            JOIN layout_member m ON m.layout_id=? AND m.member_key=j.key
            WHERE d.fact_id=? AND (?3 IS NULL OR m.member_key=?3) ORDER BY m.bit_offset,m.member_key")?;
        let mut rows = stmt.query(params![layout, id, field])?;
        let mut fields = Vec::new();
        while let Some(r) = rows.next()? {
            let mut value: Value = serde_json::from_str(r.get_ref(4)?.as_str()?)?;
            value["member"] = json!(r.get_ref(0)?.as_str()?);
            value["type"] = serde_json::from_str(r.get_ref(1)?.as_str()?)?;
            value["bit_offset"] = json!(r.get::<_, usize>(2)?);
            value["bit_width"] = json!(r.get::<_, Option<usize>>(3)?);
            fields.push(value);
        }
        ensure!(
            field.is_none() || !fields.is_empty(),
            "Unknown structure member"
        );
        Ok(
            json!({"node":origin,"boot_id":boot,"type":name,"address":format!("{address:#x}"),"size_bytes":size,
                  "available_bytes":available,"source_fragments":proof,"fields":fields}),
        )
    }
}
