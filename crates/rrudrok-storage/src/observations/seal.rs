// A signature of the ordered keys, locations and content hashes catches dropped or re-parented rows.
use anyhow::{ensure, Result};
use rusqlite::{types::ValueRef, Connection};
use sha2::{Digest, Sha256};

const INDEXES: &[&str] = &[
    "SELECT digest FROM extraction ORDER BY singleton",
    "SELECT family,count FROM record_family ORDER BY family",
    "SELECT family,ordinal,digest FROM observed_record ORDER BY family,ordinal",
    "SELECT digest,length FROM payload ORDER BY digest",
    "SELECT address,source_offset,digest FROM physical_span ORDER BY address",
    "SELECT virtual_page,physical_page FROM translated_page ORDER BY virtual_page",
    "SELECT target,layout,original_length,error FROM core_image ORDER BY target",
    "SELECT target,file_offset,digest FROM core_span ORDER BY target,file_offset",
    "SELECT family,ordinal,part,digest FROM record_bytes ORDER BY family,ordinal,part",
    "SELECT path,fingerprint,length FROM input_identity ORDER BY path",
];
pub(super) fn digest(db: &Connection) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    for query in INDEXES {
        h.update(query.as_bytes());
        let mut stmt = db.prepare(query)?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            for i in 0..columns {
                match row.get_ref(i)? {
                    ValueRef::Null => h.update([0]),
                    ValueRef::Integer(n) => {
                        h.update([1]);
                        h.update(n.to_be_bytes());
                    }
                    v @ (ValueRef::Text(_) | ValueRef::Blob(_)) => {
                        let (tag, bytes) = match v {
                            ValueRef::Text(s) => (2, s),
                            ValueRef::Blob(b) => (3, b),
                            _ => unreachable!(),
                        };
                        h.update([tag]);
                        h.update((bytes.len() as u64).to_be_bytes());
                        h.update(bytes);
                    }
                    ValueRef::Real(_) => {
                        anyhow::bail!("Unexpected floating point observation index")
                    }
                }
            }
        }
    }
    Ok(h.finalize().into())
}
pub(super) fn verify(db: &Connection) -> Result<()> {
    let expected: [u8; 32] = db.query_row(
        "SELECT digest FROM observation_seal WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    ensure!(expected == digest(db)?, "Observation index digest mismatch");
    let mut stmt = db.prepare("SELECT digest,length,bytes FROM payload")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let length: usize = row.get(1)?;
        let mut h = Sha256::new();
        if let Some(bytes) = row.get_ref(2)?.as_blob_or_null()? {
            ensure!(bytes.len() == length, "Invalid observation payload length");
            h.update(bytes);
        } else {
            let zero = [0; 4096];
            for _ in 0..length / zero.len() {
                h.update(zero);
            }
            h.update(&zero[..length % zero.len()]);
        }
        ensure!(
            h.finalize()[..] == row.get::<_, [u8; 32]>(0)?,
            "Observation payload digest mismatch"
        );
    }
    Ok(())
}
