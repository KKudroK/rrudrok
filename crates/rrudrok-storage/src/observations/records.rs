use anyhow::{ensure, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

pub(super) fn store<T: Serialize>(db: &Connection, family: &str, records: &[T]) -> Result<()> {
    db.execute(
        "INSERT INTO record_family VALUES(?,?)",
        params![family, records.len()],
    )?;
    let mut insert = db.prepare_cached("INSERT INTO observed_record VALUES(?,?,?,?)")?;
    for (ordinal, row) in records.iter().enumerate() {
        let data = serde_json::to_string(row)?;
        insert.execute(params![
            family,
            ordinal,
            data,
            &Sha256::digest(data.as_bytes())[..]
        ])?;
    }
    Ok(())
}
pub(super) fn load<T: DeserializeOwned>(db: &Connection, family: &str) -> Result<Vec<T>> {
    let count: usize = db.query_row(
        "SELECT count FROM record_family WHERE family=?",
        [family],
        |r| r.get(0),
    )?;
    let mut stmt = db.prepare_cached(
        "SELECT ordinal,data,digest FROM observed_record WHERE family=? ORDER BY ordinal",
    )?;
    let mut rows = stmt.query([family])?;
    let mut result = Vec::new();
    while let Some(r) = rows.next()? {
        let json: String = r.get(1)?;
        ensure!(
            r.get::<_, usize>(0)? == result.len()
                && Sha256::digest(json.as_bytes())[..] == r.get::<_, [u8; 32]>(2)?,
            "Damaged observation in {family}"
        );
        result.push(serde_json::from_str(&json)?);
    }
    ensure!(result.len() == count, "Missing observations in {family}");
    Ok(result)
}
pub(super) fn payload_digest(bytes: &[u8]) -> ([u8; 32], bool) {
    (Sha256::digest(bytes).into(), bytes.iter().any(|&b| b != 0))
}
pub(super) fn insert_payload(
    db: &Connection,
    digest: [u8; 32],
    bytes: &[u8],
    non_zero: bool,
) -> Result<[u8; 32]> {
    let value = non_zero.then_some(bytes);
    db.prepare_cached("INSERT INTO payload VALUES(?,?,?) ON CONFLICT(digest) DO NOTHING")?
        .execute(params![digest, bytes.len(), value])?;
    Ok(digest)
}
pub(super) fn payload(db: &Connection, bytes: &[u8]) -> Result<[u8; 32]> {
    let (digest, non_zero) = payload_digest(bytes);
    insert_payload(db, digest, bytes, non_zero)
}
pub(super) fn unpack(digest: [u8; 32], length: usize, bytes: Option<&[u8]>) -> Result<Vec<u8>> {
    let data = match bytes {
        Some(b) => b.to_vec(),
        None => vec![0; length],
    };
    ensure!(
        data.len() == length && Sha256::digest(&data)[..] == digest,
        "Observation payload digest mismatch"
    );
    Ok(data)
}
/// Copy a payload whose digest was already verified by `seal::verify`. Zero payloads stay zeroed in anonymous mmaps.
pub(super) fn copy_verified_payload(
    dst: &mut [u8],
    length: usize,
    bytes: Option<&[u8]>,
) -> Result<()> {
    ensure!(dst.len() == length, "Observation payload target mismatch");
    if let Some(b) = bytes {
        ensure!(b.len() == length, "Observation payload digest mismatch");
        dst.copy_from_slice(b);
    }
    Ok(())
}
pub(super) fn store_bytes(
    db: &Connection,
    family: &str,
    ordinal: usize,
    part: usize,
    bytes: &[u8],
) -> Result<()> {
    if !bytes.is_empty() {
        db.prepare_cached("INSERT INTO record_bytes VALUES(?,?,?,?)")?
            .execute(params![family, ordinal, part, payload(db, bytes)?])?;
    }
    Ok(())
}
pub(super) fn load_bytes(
    db: &Connection,
    family: &str,
    ordinal: usize,
    part: usize,
) -> Result<Vec<u8>> {
    let row:Option<([u8;32],usize,Option<Vec<u8>>)>=db.prepare_cached("SELECT p.digest,p.length,p.bytes FROM record_bytes r JOIN payload p USING(digest) WHERE family=? AND ordinal=? AND part=?")?.query_row(params![family,ordinal,part],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    match row {
        Some((digest, len, bytes)) => unpack(digest, len, bytes.as_deref()),
        None => Ok(Vec::new()),
    }
}
