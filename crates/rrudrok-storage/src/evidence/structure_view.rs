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
        let db = if self.sub_nodes.is_empty() {
            &self.conn
        } else {
            let n = node.context("Select --node when reading a cluster kernel address")?;
            let sub = self
                .sub_nodes
                .iter()
                .find(|s| s.node_name == n || s.node_id == n)
                .context("Unknown node")?;
            &sub.conn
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
