use super::{coverage, fact};
use crate::writer::{BinPackWriter, WriteParams};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

// Store the whole reachable instance. Layouts describe nested fields as well as scalars.
// Pages that cannot be translated are gaps, including when the next page is readable.
pub(super) fn collect(db: &Connection, p: &WriteParams<'_>) -> Result<()> {
    let report = p.kernel_report;
    let kernel = &report.kernel;
    let mut roots: BTreeMap<&str, BTreeMap<u64, i64>> = BTreeMap::new();
    for (kind, table, column) in [
        ("task_struct", "task_obs", "task_addr"),
        ("file", "fd_obs", "file_addr"),
        ("inode", "file_obs", "inode_addr"),
        ("sock", "socket_obs", "socket_addr"),
    ] {
        let mut stmt = db.prepare(&format!(
            "SELECT {column},min(primary_span) FROM {table} JOIN fact USING(fact_id)
                            WHERE {column} IS NOT NULL GROUP BY {column}"
        ))?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let address = u64::from_be_bytes(r.get(0)?);
            if address != 0 {
                roots.entry(kind).or_default().insert(address, r.get(1)?);
            }
        }
    }
    let pack_path = "blobs/kernel_structures.bin";
    let mut pack = BinPackWriter::create(p.out_dir, pack_path)?;
    let mut known = db.prepare("SELECT digest FROM stored_blob")?;
    let mut blobs = known
        .query_map([], |r| r.get::<_, [u8; 32]>(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    let mut proven =
        db.prepare_cached("INSERT INTO fact_proof VALUES(?,1,?,'structure_fragment',?)")?;
    let mut payload = db.prepare_cached(
        "INSERT INTO fact_payload VALUES(?,'structure_fragment',?,'bytes','1',?)",
    )?;
    let mut span=db.prepare_cached("INSERT INTO source_span(capture_id,input_id,span_key,form,file_offset,byte_length,address_space,address_be)
             SELECT 1,input_id,?,'bytes',?,?,'kernel_virtual',? FROM source_input WHERE input_key='lime:primary' RETURNING span_id")?;
    for (name, addresses) in roots {
        let cov = coverage(
            db,
            "structure",
            name,
            "addresses identified by kernel decoder",
            "unknown",
        )?;
        let Some(ty) = kernel.isf.user_types.get(name) else {
            db.execute("UPDATE read_coverage SET state='unsupported',reason='ISF type absent' WHERE coverage_id=?",[cov])?;
            continue;
        };
        ensure!(ty.size <= 16 * 1024 * 1024, "Invalid kernel structure size");
        let mut members = BTreeMap::new();
        for (member, f) in &ty.fields {
            let bits = kernel.isf.bitfield_info(name, member);
            let offset = f.offset * 8 + bits.map_or(0, |(_, pos, _)| u64::from(pos));
            let width = bits
                .map(|(_, _, w)| u64::from(w))
                .or_else(|| kernel.isf.field_type_size(f).and_then(|n| n.checked_mul(8)));
            members.insert(member, (offset, width, f.type_info.to_string()));
        }
        let digest = Sha256::digest(serde_json::to_vec(&json!([name, ty.size, members]))?);
        let layout:i64=db.query_row("INSERT INTO type_layout(capture_id,input_id,format,type_key,abi,layout_digest,size_bits,byte_order)
              SELECT 1,input_id,'ISF',?,'linux-x86_64',?,?,'little' FROM source_input WHERE input_key='kernel:isf' RETURNING layout_id",
              params![name,&digest[..],ty.size*8],|r|r.get(0))?;
        for (member, (offset, width, desc)) in &members {
            // Flexible tails have no fixed width within this type.
            let width = width.filter(|w| offset.checked_add(*w).is_some_and(|n| n <= ty.size * 8));
            db.execute(
                "INSERT INTO layout_member VALUES(?,?,?,?,?)",
                params![layout, member, desc, offset, width],
            )?;
        }
        let mut recovered = 0;
        let attempted = addresses.len();
        for (address, origin) in addresses {
            let key = format!("{name}/{address:016x}");
            let id = fact(db, "structure", &key, origin, cov, "kernel-isf", None)?;
            db.execute(
                "INSERT INTO structure_obs VALUES(?,'structure',1,?,'kernel_virtual','kernel',?)",
                params![id, layout, &address.to_be_bytes()[..]],
            )?;
            let mut bytes = vec![0u8; ty.size as usize];
            let mut present = vec![false; ty.size as usize];
            let mut fragments = Vec::new();
            let mut pos = 0;
            let mut got = 0;
            while pos < ty.size {
                let Some(va) = address.checked_add(pos) else {
                    break;
                };
                let mut n = (4096 - va % 4096).min(ty.size - pos);
                let physical = kernel.layer.translate(va).ok().and_then(|pa| {
                    let range = kernel.case.find_range(pa)?;
                    let off = range.payload_offset?.checked_add(pa - range.start)?;
                    n = n.min(range.end - pa);
                    Some((pa, off))
                });
                if let Some((pa, off)) = physical {
                    if let Some(data) = kernel.case.slice_physical(pa, n as usize) {
                        let hash: [u8; 32] = Sha256::digest(data).into();
                        if blobs.insert(hash) {
                            let (pack_off, len, _) = pack.append_bytes(data)?;
                            db.execute(
                                "INSERT INTO stored_blob VALUES(?,?,?,?)",
                                params![&hash[..], pack_path, pack_off, len],
                            )?;
                        }
                        let sid: i64 = span.query_row(
                            params![
                                format!("structure/{key}/{pos}"),
                                off,
                                n,
                                &va.to_be_bytes()[..]
                            ],
                            |r| r.get(0),
                        )?;
                        proven.execute(params![id, sid, pos])?;
                        payload.execute(params![id, pos, &hash[..]])?;
                        bytes[pos as usize..(pos + n) as usize].copy_from_slice(data);
                        present[pos as usize..(pos + n) as usize].fill(true);
                        fragments.push(json!({"instance_offset":pos,"length":n,"lime_offset":off}));
                        got += n;
                    }
                }
                pos += n;
            }
            let mut values = serde_json::Map::new();
            for (&member, &(offset, width, _)) in &members {
                let width =
                    width.filter(|w| offset.checked_add(*w).is_some_and(|n| n <= ty.size * 8));
                let value = match width {
                    None => json!({"status":"unknown_width"}),
                    Some(bits) => {
                        let range = (offset / 8) as usize..((offset + bits).div_ceil(8)) as usize;
                        if present[range.clone()].iter().all(|&v| v) {
                            let raw = &bytes[range];
                            let mut field =
                                json!({"status":"available","storage_hex":hex::encode(raw)});
                            if (1..=64).contains(&bits) {
                                let word = raw
                                    .iter()
                                    .enumerate()
                                    .fold(0u128, |v, (i, &b)| v | (u128::from(b) << (8 * i)));
                                field["unsigned_bits"] = json!(((word >> (offset % 8))
                                    & ((1u128 << bits) - 1))
                                    .to_string());
                            }
                            field
                        } else {
                            json!({"status":"read_error"})
                        }
                    }
                };
                values.insert(member.clone(), value);
            }
            db.execute(
                "INSERT INTO decoded_structure_fields VALUES(?,?,?,?)",
                params![
                    id,
                    got,
                    serde_json::to_string(&fragments)?,
                    serde_json::to_string(&values)?
                ],
            )?;
            if got == ty.size {
                recovered += 1;
            } else {
                db.execute(
                    "INSERT INTO field_gap VALUES(?,'$bytes','read_error',?)",
                    params![id, format!("{got}/{} bytes available", ty.size)],
                )?;
                if got == 0 {
                    db.execute(
                        "UPDATE fact SET certainty='candidate' WHERE fact_id=?",
                        [id],
                    )?;
                }
            }
        }
        db.execute("UPDATE read_coverage SET state=?,attempted=?,recovered=?,count_unit='complete instances' WHERE coverage_id=?",
            params![if recovered==attempted {"complete"}else{"partial"},attempted,recovered,cov])?;
    }
    let (path, len, hash) = pack.finish()?;
    db.execute(
        "INSERT INTO artifacts(path,kind,sha256,size_bytes) VALUES(?,'structure_bytes',?,?)",
        params![path, hash, len],
    )?;
    Ok(())
}
