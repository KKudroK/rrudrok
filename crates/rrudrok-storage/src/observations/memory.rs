use super::records::{copy_verified_payload, unpack};
#[cfg(test)]
use super::records::{insert_payload, payload_digest};
use anyhow::{ensure, Context, Result};
use memmap2::{Mmap, MmapMut};
#[cfg(test)]
use rayon::prelude::*;
use rrudrok_core::{
    capture::{PhysRange, RangeStatus},
    elf_core::{
        ElfCore, FileByteRange, MappedFileEntry, MappingInfo, PodTarget, PrPsInfo, PrStatus,
        PtLoadSegment,
    },
};

#[cfg(test)]
use rusqlite::params;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const CHUNK: u64 = 256 * 1024;

pub(super) struct PhysicalMemory {
    pub map: Mmap,
    pub ranges: Vec<PhysRange>,
    pub offsets: Vec<u64>,
}
pub(super) fn load_physical(db: &Connection) -> Result<PhysicalMemory> {
    let total: usize = db.query_row(
        "SELECT coalesce(sum(length),0) FROM physical_span JOIN payload USING(digest)",
        [],
        |r| r.get(0),
    )?;
    let mut map = MmapMut::map_anon(total.max(1))?;
    let mut ranges = Vec::new();
    let mut offsets = Vec::new();
    let mut written = 0;
    let mut previous = 0;
    let mut stmt=db.prepare("SELECT address,source_offset,length,bytes FROM physical_span JOIN payload USING(digest) ORDER BY address")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let start: u64 = r.get(0)?;
        let length: usize = r.get(2)?;
        ensure!(
            start >= previous && length <= CHUNK as usize,
            "Overlapping or oversized physical observation"
        );
        let end = start
            .checked_add(length as u64)
            .context("Physical span overflow")?;
        copy_verified_payload(
            &mut map[written..written + length],
            length,
            r.get_ref(3)?.as_blob_or_null()?,
        )?;
        ranges.push(PhysRange {
            start,
            end,
            status: RangeStatus::Selected,
            payload_offset: Some(r.get(1)?),
        });
        offsets.push(written as u64);
        written += length;
        previous = end;
    }
    ensure!(written == total, "Physical observation length mismatch");
    Ok(PhysicalMemory {
        map: map.make_read_only()?,
        ranges,
        offsets,
    })
}
pub(super) fn translations(db: &Connection) -> Result<BTreeMap<u64, u64>> {
    let mut stmt = db.prepare("SELECT virtual_page,physical_page FROM translated_page")?;
    let rows = stmt.query_map([], |r| Ok((u64::from_be_bytes(r.get(0)?), r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

#[derive(Serialize, Deserialize)]
struct CoreLayout {
    segments: Vec<PtLoadSegment>,
    prstatus: Vec<PrStatus>,
    prpsinfo: Option<PrPsInfo>,
    mapped_files: Vec<MappedFileEntry>,
    mappings: Vec<MappingInfo>,
    auxv: Vec<(u64, u64)>,
    covered_file_ranges: Vec<FileByteRange>,
}

#[cfg(test)]
pub(super) fn save_core(db: &Connection, t: &PodTarget) -> Result<()> {
    let core = match ElfCore::open_with_mappings(&t.core_path, &t.manifest_mappings) {
        Ok(c) => c,
        Err(e) => {
            db.execute(
                "INSERT INTO core_image VALUES(?,NULL,0,?)",
                params![t.target_id, format!("{e:#}")],
            )?;
            return Ok(());
        }
    };
    // Save only bytes of mapped PT_LOAD segments. Program headers and notes are represented by the decoded layout.
    let mut spans = Vec::new();
    for s in &core.segments {
        let end = s
            .p_offset
            .checked_add(s.p_filesz)
            .context("Core segment overflow")?
            .min(core.map.len() as u64);
        if end > s.p_offset {
            spans.push(FileByteRange {
                start: s.p_offset,
                end,
            });
        }
    }
    let layout = CoreLayout {
        segments: core.segments,
        prstatus: core.prstatus,
        prpsinfo: core.prpsinfo,
        mapped_files: core.mapped_files,
        mappings: core.mappings,
        auxv: core.auxv,
        covered_file_ranges: core.covered_file_ranges,
    };
    db.execute(
        "INSERT INTO core_image VALUES(?,?,?,NULL)",
        params![t.target_id, serde_json::to_string(&layout)?, core.map.len()],
    )?;
    let mut chunks: Vec<(u64, u64)> = Vec::new();
    for span in rrudrok_core::elf_core::normalize_file_byte_ranges(&spans) {
        for start in (span.start..span.end).step_by(CHUNK as usize) {
            chunks.push((start, span.end.min(start + CHUNK)));
        }
    }
    let map = &core.map;
    let hashed: Vec<_> = chunks
        .par_iter()
        .map(|&(start, end)| payload_digest(&map[start as usize..end as usize]))
        .collect();
    let mut stmt = db.prepare_cached("INSERT INTO core_span VALUES(?,?,?)")?;
    for ((start, end), (digest, non_zero)) in chunks.into_iter().zip(hashed) {
        let data = &map[start as usize..end as usize];
        stmt.execute(params![
            t.target_id,
            start,
            insert_payload(db, digest, data, non_zero)?
        ])?;
    }
    Ok(())
}

pub(super) fn load_core(db: &Connection, t: &PodTarget) -> Result<ElfCore> {
    let (json, len, error): (Option<String>, usize, Option<String>) = db.query_row(
        "SELECT layout,original_length,error FROM core_image WHERE target=?",
        [&t.target_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if let Some(error) = error {
        anyhow::bail!("{error}")
    }
    let layout: CoreLayout = serde_json::from_str(&json.context("Missing core layout")?)?;
    let mut map = MmapMut::map_anon(len.max(1))?;
    let mut stmt=db.prepare("SELECT file_offset,length,bytes FROM core_span JOIN payload USING(digest) WHERE target=? ORDER BY file_offset")?;
    let mut rows = stmt.query([&t.target_id])?;
    let mut observed = Vec::new();
    while let Some(r) = rows.next()? {
        let start: usize = r.get(0)?;
        let n: usize = r.get(1)?;
        ensure!(n <= CHUNK as usize, "Oversized core span");
        let end = start
            .checked_add(n)
            .filter(|&end| end <= len)
            .context("Invalid core span")?;
        copy_verified_payload(&mut map[start..end], n, r.get_ref(2)?.as_blob_or_null()?)?;
        observed.push(FileByteRange {
            start: start as u64,
            end: end as u64,
        });
    }
    let expected: Vec<_> = layout
        .segments
        .iter()
        .filter_map(|s| {
            let end = s.p_offset.saturating_add(s.p_filesz).min(len as u64);
            (end > s.p_offset).then_some(FileByteRange {
                start: s.p_offset,
                end,
            })
        })
        .collect();
    ensure!(
        rrudrok_core::elf_core::normalize_file_byte_ranges(&expected)
            == rrudrok_core::elf_core::normalize_file_byte_ranges(&observed),
        "Incomplete core segment coverage"
    );
    Ok(ElfCore {
        path: t.core_path.clone(),
        map: map.make_read_only()?,
        segments: layout.segments,
        prstatus: layout.prstatus,
        prpsinfo: layout.prpsinfo,
        mapped_files: layout.mapped_files,
        mappings: layout.mappings,
        auxv: layout.auxv,
        covered_file_ranges: rrudrok_core::elf_core::normalize_file_byte_ranges(&observed),
    })
}

/// Return precisely the requested physical bytes, including requests crossing stored chunk boundaries.
pub(crate) fn read_file_extent(
    db: &Connection,
    mut address: u64,
    length: usize,
) -> Result<Vec<u8>> {
    let end = address
        .checked_add(length as u64)
        .context("Physical read overflow")?;
    let mut result = Vec::with_capacity(length);
    let mut stmt=db.prepare_cached("SELECT address,digest,length,bytes FROM physical_span JOIN payload USING(digest) WHERE address<=? ORDER BY address DESC LIMIT 1")?;
    while address < end {
        let mut rows = stmt.query([address])?;
        let r = rows.next()?.context("No observed physical span")?;
        let start: u64 = r.get(0)?;
        let count: usize = r.get(2)?;
        ensure!(count <= CHUNK as usize, "Oversized physical span");
        let offset = usize::try_from(address - start)?;
        ensure!(
            offset < count,
            "Physical span is unavailable at {address:#x}"
        );
        let bytes = unpack(r.get(1)?, count, r.get_ref(3)?.as_blob_or_null()?)?;
        let n = (count - offset).min((end - address) as usize);
        result.extend_from_slice(&bytes[offset..offset + n]);
        address += n as u64;
    }
    Ok(result)
}
