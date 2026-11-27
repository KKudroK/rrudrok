use crate::reader::AnalysisReader;
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

impl AnalysisReader {
    /// Resolve only within the named capture. A kernel virtual address can recur on another node.
    pub fn structure_fields(
        &self,
        node: Option<&str>,
        name: &str,
        address: u64,
        field: Option<&str>,
    ) -> Result<Value> {
        let (db, dir) = if self.sub_nodes.is_empty() {
            (&self.conn, self.out_dir.as_path())
        } else {
            let n = node.context("Select --node when reading a cluster kernel address")?;
            let sub = self
                .sub_nodes
                .iter()
                .find(|s| s.node_name == n || s.node_id == n)
                .context("Unknown node")?;
            (&sub.conn, sub.dir.as_path())
        };
        let supported: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='structure_obs')",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            supported,
            "This result predates stored kernel structure fields"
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
        ensure!(size <= 16 * 1024 * 1024, "Invalid kernel structure size");
        let (bytes, present, proof) = load_instance(db, dir, id, size)?;
        let mut stmt = db.prepare(
            "SELECT member_key,bit_offset,bit_width,type_name FROM layout_member
            WHERE layout_id=? AND (?2 IS NULL OR member_key=?2) ORDER BY bit_offset,member_key",
        )?;
        let mut rows = stmt.query(params![layout, field])?;
        let mut fields = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let offset: usize = row.get(1)?;
            let width: Option<usize> = row.get(2)?;
            let desc: Value = serde_json::from_str(row.get_ref(3)?.as_str()?)?;
            let mut item = json!({"member":name,"type":desc,"bit_offset":offset,"bit_width":width});
            let Some(bits) = width else {
                item["status"] = json!("unknown_width");
                fields.push(item);
                continue;
            };
            let start = offset / 8;
            let end = offset
                .checked_add(bits)
                .context("Member range overflow")?
                .div_ceil(8);
            if end > size || !present[start..end].iter().all(|b| *b) {
                item["status"] = json!("read_error");
            } else {
                let raw = &bytes[start..end];
                item["status"] = json!("available");
                item["storage_hex"] = json!(hex::encode(raw));
                if bits > 0 && bits <= 64 {
                    let mut value = 0u128;
                    for (i, &b) in raw.iter().enumerate() {
                        value |= u128::from(b) << (i * 8);
                    }
                    item["unsigned_bits"] =
                        json!(((value >> (offset % 8)) & ((1u128 << bits) - 1)).to_string());
                }
            }
            fields.push(item);
        }
        ensure!(
            field.is_none() || !fields.is_empty(),
            "Unknown structure member"
        );
        Ok(
            json!({"node":origin,"boot_id":boot,"type":name,"address":format!("{address:#x}"),"size_bytes":size,
                  "available_bytes":present.iter().filter(|b|**b).count(),"source_fragments":proof,"fields":fields}),
        )
    }
}

fn load_instance(
    db: &Connection,
    dir: &Path,
    id: i64,
    size: usize,
) -> Result<(Vec<u8>, Vec<bool>, Vec<Value>)> {
    let mut bytes = vec![0; size];
    let mut present = vec![false; size];
    let mut proof = Vec::new();
    let mut stmt=db.prepare("SELECT p.ordinal,b.pack_offset,b.byte_length,b.digest,s.file_offset,s.byte_length,b.pack_path FROM fact_payload p
          JOIN stored_blob b USING(digest) JOIN fact_proof pr ON pr.fact_id=p.fact_id AND pr.role=p.role AND pr.ordinal=p.ordinal
          JOIN source_span s USING(span_id) WHERE p.fact_id=? AND p.role='structure_fragment' ORDER BY p.ordinal")?;
    let mut rows = stmt.query([id])?;
    let mut files = std::collections::BTreeMap::new();
    while let Some(r) = rows.next()? {
        let offset: usize = r.get(0)?;
        let length: usize = r.get(2)?;
        let end = offset
            .checked_add(length)
            .context("Structure range overflow")?;
        ensure!(
            end <= size
                && !present[offset..end].iter().any(|b| *b)
                && length == r.get::<_, usize>(5)?,
            "Invalid structure fragment"
        );
        let rel = r.get_ref(6)?.as_str()?;
        ensure!(
            matches!(rel, "blobs/kernel_structures.bin" | "blobs/audit_runs.bin"),
            "Unexpected structure pack"
        );
        let pack = match files.entry(rel.to_owned()) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let path = dir.join(rel).canonicalize()?;
                ensure!(
                    path.starts_with(dir.canonicalize()?),
                    "Evidence pack outside analysis bundle"
                );
                e.insert(File::open(path)?)
            }
        };
        pack.seek(SeekFrom::Start(r.get(1)?))?;
        pack.read_exact(&mut bytes[offset..end])?;
        ensure!(
            &Sha256::digest(&bytes[offset..end])[..] == r.get_ref(3)?.as_blob()?,
            "Structure fragment digest mismatch"
        );
        present[offset..end].fill(true);
        proof.push(
            json!({"instance_offset":offset,"length":length,"lime_offset":r.get::<_,u64>(4)?}),
        );
    }
    Ok((bytes, present, proof))
}
