//! Retain file-backed process memory without requiring a runtime decoder.
use crate::observations::Inputs;
use anyhow::{ensure, Context, Result};
use rrudrok_core::elf_core::{
    normalize_file_byte_ranges, FileByteRange, ManifestMemoryGap, MappingInfo, PodTarget,
};
use rusqlite::{params, Connection};
use std::{
    fs::File,
    io::{BufReader, Cursor, Read, Seek, SeekFrom},
    path::Path,
};

#[cfg_attr(not(test), allow(dead_code))]
const CHUNK: usize = 256 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct ProgramHeader {
    pub(crate) index: u64,
    pub(crate) kind: u32,
    pub(crate) flags: u32,
    pub(crate) offset: u64,
    pub(crate) vaddr: u64,
    pub(crate) filesz: u64,
    pub(crate) memsz: u64,
}

pub(crate) struct ProgramHeaders {
    pub(crate) entries: Vec<ProgramHeader>,
    pub(crate) declared: u64,
    pub(crate) truncated: bool,
    pub(crate) machine: u16,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(b[i..i + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

pub(crate) fn program_headers(file: &mut File, len: u64) -> Result<ProgramHeaders> {
    let mut reader = BufReader::new(file);
    let mut eh = [0u8; 64];
    reader
        .read_exact(&mut eh)
        .context("Incomplete ELF header")?;
    ensure!(
        &eh[..6] == b"\x7fELF\x02\x01" && u16_at(&eh, 16) == 4,
        "Expected an ELF64 little-endian Core"
    );
    let start = u64_at(&eh, 32);
    let stride = u64::from(u16_at(&eh, 54));
    let count = u16_at(&eh, 56);
    let declared = if count == 0xffff {
        let section = u64_at(&eh, 40);
        ensure!(
            section > 0 && u16_at(&eh, 58) >= 64,
            "Missing ELF extended program header count"
        );
        reader.seek(SeekFrom::Start(section))?;
        let mut sh = [0u8; 64];
        reader
            .read_exact(&mut sh)
            .context("Incomplete ELF extended count")?;
        u64::from(u32_at(&sh, 44))
    } else {
        u64::from(count)
    };
    ensure!(
        declared == 0 || (stride >= 56 && start >= 64),
        "Invalid ELF program header table"
    );
    let available = if declared == 0 || len.saturating_sub(start) < 56 {
        0
    } else {
        (1 + (len - start - 56) / stride).min(declared)
    };
    let mut entries = Vec::new();
    if available > 0 {
        reader.seek(SeekFrom::Start(start))?;
    }
    for index in 0..available {
        let mut ph = [0u8; 56];
        reader.read_exact(&mut ph)?;
        let kind = u32_at(&ph, 0);
        if matches!(kind, 1 | 4) {
            entries.push(ProgramHeader {
                index,
                kind,
                flags: u32_at(&ph, 4),
                offset: u64_at(&ph, 8),
                vaddr: u64_at(&ph, 16),
                filesz: u64_at(&ph, 32),
                memsz: u64_at(&ph, 40),
            });
        }
        if stride != 56 && index + 1 < available {
            reader.seek_relative((stride - 56) as i64)?;
        }
    }
    Ok(ProgramHeaders {
        entries,
        declared,
        truncated: available < declared,
        machine: u16_at(&eh, 18),
    })
}

#[cfg_attr(not(test), allow(dead_code))]
fn set_status(db: &Connection, id: &str, status: &str, detail: &str) -> Result<()> {
    db.execute(
        "UPDATE memory_sources SET inventory_status=?,detail=? WHERE input_id=?",
        params![status, detail, id],
    )?;
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn store(
    db: &Connection,
    inputs: Inputs<'_>,
    id: &str,
    target: &str,
    path: &Path,
    pod: Option<&PodTarget>,
    manifest_gaps: Option<(&str, &[ManifestMemoryGap])>,
) -> Result<()> {
    db.execute("INSERT INTO memory_sources(input_id,address_space,target_id,inventory_status) VALUES(?,'process_virtual',?,'complete')",params![id,target])?;
    let mappings = pod
        .map(|p| p.manifest_mappings.as_slice())
        .unwrap_or_default();
    let gaps = if let Some((manifest_id, gaps)) = manifest_gaps {
        let mut add=db.prepare_cached("INSERT INTO memory_manifest_gaps(input_id,manifest_input_id,entry_index,start_address,byte_length,status,reason,errno) VALUES(?,?,?,?,?,?,?,?)")?;
        for (index, gap) in gaps.iter().enumerate() {
            add.execute(params![
                id,
                manifest_id,
                index,
                format!("{:016x}", gap.start),
                gap.end - gap.start,
                gap.status,
                gap.reason,
                gap.errno
            ])?;
        }
        gaps
    } else {
        &[]
    };
    let coverage = ManifestCoverage { mappings, gaps };
    match inputs {
        Inputs::Capture => {
            let opened = (|| -> Result<_> {
                let mut file = File::open(path)?;
                let len = file.metadata()?.len();
                let headers = program_headers(&mut file, len)?;
                Ok((file, len, headers))
            })();
            let (mut file, len, headers) = match opened {
                Ok(opened) => opened,
                Err(error) => return set_status(db, id, "unavailable", &format!("{error:#}")),
            };
            let initial_issue = headers
                .truncated
                .then_some("Truncated program header table");
            store_regions(db, id, &mut file, len, &headers, coverage, initial_issue)?;
            crate::elf_notes::store(db, id, &mut file, len, headers.machine, &headers.entries)?;
        }
        Inputs::Observations { .. } => {
            let Some(pod) = pod else {
                return set_status(
                    db,
                    id,
                    "unavailable",
                    "Legacy archive has no daemon Core layout",
                );
            };
            let core = match inputs.core(pod) {
                Ok(core) => core,
                Err(error) => return set_status(db, id, "unavailable", &format!("{error:#}")),
            };
            // load_core validates all file-backed span coverage before returning. The
            // archive's layout has no original program-header indices or PT_NOTE bytes.
            let entries: Vec<_> = core
                .segments
                .iter()
                .enumerate()
                .map(|(index, s)| ProgramHeader {
                    index: index as u64,
                    kind: 1,
                    flags: s.p_flags,
                    offset: s.p_offset,
                    vaddr: s.p_vaddr,
                    filesz: s.p_filesz,
                    memsz: s.p_memsz,
                })
                .collect();
            let headers = ProgramHeaders {
                declared: entries.len() as u64,
                entries,
                truncated: false,
                machine: 0,
            };
            store_regions(db,id,&mut Cursor::new(&core.map[..]),core.map.len() as u64,&headers,coverage,
                Some("Legacy archive supplies decoded PT_LOAD layout and retained bytes; original headers and notes unavailable"))?;
        }
    }
    Ok(())
}

#[cfg_attr(not(test), allow(dead_code))]
struct ManifestCoverage<'a> {
    mappings: &'a [MappingInfo],
    gaps: &'a [ManifestMemoryGap],
}

#[cfg_attr(not(test), allow(dead_code))]
fn store_regions(
    db: &Connection,
    id: &str,
    reader: &mut (impl Read + Seek),
    len: u64,
    headers: &ProgramHeaders,
    coverage: ManifestCoverage<'_>,
    initial_issue: Option<&str>,
) -> Result<()> {
    let mut region=db.prepare_cached("INSERT INTO memory_regions(input_id,region_index,start_address,byte_length,file_offset,file_size,flags,region_kind) VALUES(?,?,?,?,?,?,?,?)")?;
    let mut extent=db.prepare_cached("INSERT INTO memory_extents(input_id,region_index,relative_offset,byte_length,status,source_offset,data) VALUES(?,?,?,?,?,?,?)")?;
    let mut covered = Vec::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut issue = initial_issue.map(str::to_string);
    for h in headers.entries.iter().filter(|h| h.kind == 1) {
        let valid_geometry = h.filesz <= h.memsz
            && h.memsz <= i64::MAX as u64
            && h.offset <= i64::MAX as u64
            && h.offset
                .checked_add(h.filesz)
                .is_some_and(|v| v <= i64::MAX as u64)
            && (h.memsz == 0 || h.vaddr.checked_add(h.memsz - 1).is_some());
        if !valid_geometry {
            let message = format!("Invalid PT_LOAD geometry at program header {}", h.index);
            db.execute("INSERT INTO diagnostics(engine_name,severity,code,target_id,message) SELECT 'memory_inventory','warning','invalid_load',target_id,? FROM memory_sources WHERE input_id=?",params![message,id])?;
            issue.get_or_insert(message);
            continue;
        }
        region.execute(params![
            id,
            h.index,
            format!("{:016x}", h.vaddr),
            h.memsz,
            h.offset,
            h.filesz,
            h.flags,
            "elf_pt_load"
        ])?;
        if !coverage.mappings.is_empty() || !coverage.gaps.is_empty() {
            covered.push(FileByteRange {
                start: h.vaddr,
                end: h.vaddr.saturating_add(h.memsz),
            });
        }
        let file_bytes = h.filesz.min(len.saturating_sub(h.offset));
        let mut cursor = 0;
        let mut seek_needed = true;
        while cursor < file_bytes {
            let n = (file_bytes - cursor).min(CHUNK as u64) as usize;
            let bytes = &mut buffer[..n];
            let offset = h.offset + cursor;
            let read = (|| {
                if seek_needed {
                    reader.seek(SeekFrom::Start(offset))?;
                }
                reader.read(bytes)
            })();
            let (status, data, taken) = match read {
                Ok(0) => ("truncated", None, file_bytes - cursor),
                Ok(n) if bytes[..n].iter().all(|b| *b == 0) => ("zero", None, n as u64),
                Ok(n) => ("stored", Some(&bytes[..n]), n as u64),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    issue.get_or_insert_with(|| {
                        format!("Core read error at file offset {offset}: {error}")
                    });
                    (
                        "read_error",
                        None,
                        (file_bytes - cursor).min(4096 - offset % 4096),
                    )
                }
            };
            if status == "truncated" {
                issue.get_or_insert_with(|| "Core ended before the declared file size".into());
            }
            extent.execute(params![id, h.index, cursor, taken, status, offset, data])?;
            cursor += taken;
            seek_needed = status == "read_error";
        }
        if file_bytes < h.filesz {
            extent.execute(params![
                id,
                h.index,
                file_bytes,
                h.filesz - file_bytes,
                "truncated",
                h.offset + file_bytes,
                None::<&[u8]>
            ])?;
            issue
                .get_or_insert_with(|| "PT_LOAD data extends past the end of the Core file".into());
        }
        if h.filesz < h.memsz {
            extent.execute(params![
                id,
                h.index,
                h.filesz,
                h.memsz - h.filesz,
                "not_captured",
                None::<u64>,
                None::<&[u8]>
            ])?;
            issue.get_or_insert_with(|| "PT_LOAD memory has no corresponding file bytes".into());
        }
    }
    // A PodDump read failure can split one mapping into multiple PT_LOADs. Never
    // treat padding between them as process memory.
    let load_ranges = normalize_file_byte_ranges(&covered);
    let mut gap_index = headers.declared;
    // The manifest records the acquisition reason, even when a conflicting ELF
    // segment covers the same address. Only synthesize gap extents outside loads.
    let mut annotated = Vec::new();
    for gap in coverage.gaps {
        for range in uncovered_ranges(gap.start, gap.end, &load_ranges) {
            insert_manifest_gap(db, id, gap_index, range, gap.flags, &gap.status)?;
            gap_index += 1;
            annotated.push(range);
        }
        if gap.status == "read_error" {
            issue.get_or_insert_with(|| "PodDump recorded a memory read failure".to_owned());
        }
    }
    let mut known = load_ranges;
    known.extend(annotated);
    let known = normalize_file_byte_ranges(&known);
    let explicit_end = gap_index;
    for m in coverage.mappings {
        for range in uncovered_ranges(m.start, m.end, &known) {
            insert_manifest_gap(db, id, gap_index, range, Some(m.flags), "not_captured")?;
            gap_index += 1;
        }
    }
    if gap_index > explicit_end {
        issue.get_or_insert_with(|| {
            "Selected manifest mappings include ranges without a PT_LOAD".into()
        });
    }
    if let Some(issue) = issue {
        set_status(db, id, "partial", &issue)?;
    }
    Ok(())
}

pub(crate) fn uncovered_ranges(
    start: u64,
    end: u64,
    covered: &[FileByteRange],
) -> Vec<FileByteRange> {
    let mut cur = start;
    let mut gaps = Vec::new();
    let first = covered.partition_point(|r| r.end <= start);
    for r in covered[first..].iter().take_while(|r| r.start < end) {
        if cur < r.start {
            gaps.push(FileByteRange {
                start: cur,
                end: r.start,
            });
        }
        cur = cur.max(r.end);
    }
    if cur < end {
        gaps.push(FileByteRange { start: cur, end });
    }
    gaps
}

#[cfg_attr(not(test), allow(dead_code))]
fn insert_manifest_gap(
    db: &Connection,
    id: &str,
    index: u64,
    range: FileByteRange,
    flags: Option<u32>,
    status: &str,
) -> Result<()> {
    db.prepare_cached("INSERT INTO memory_regions(input_id,region_index,start_address,byte_length,flags,region_kind) VALUES(?,?,?,?,?,'manifest_gap')")?.execute(params![id,index,format!("{:016x}",range.start),range.end-range.start,flags])?;
    db.prepare_cached("INSERT INTO memory_extents(input_id,region_index,relative_offset,byte_length,status) VALUES(?,?,0,?,?)")?.execute(params![id,index,range.end-range.start,status])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn keeps_exact_bytes_zeroes_and_unavailable_ranges_separate() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; CREATE TABLE inputs(input_id TEXT PRIMARY KEY);",
        )?;
        db.execute_batch(include_str!("../sql/core_inventory.sql"))?;
        db.execute_batch("INSERT INTO inputs VALUES('core'); INSERT INTO memory_sources VALUES('core','process_virtual','42:7','complete',NULL);")?;
        let base = 0xffff_ffff_ffe0_1000;
        let payload_offset = 8u64;
        let mut bytes = vec![0; CHUNK + 11];
        bytes[8..11].copy_from_slice(&[7, 8, 9]);
        let n = bytes.len() as u64;
        let headers = ProgramHeaders {
            entries: vec![ProgramHeader {
                index: 1,
                kind: 1,
                flags: 5,
                offset: payload_offset,
                vaddr: base,
                filesz: n,
                memsz: n + 13,
            }],
            declared: 2,
            truncated: false,
            machine: 62,
        };
        let maps = [MappingInfo {
            start: base - 4,
            end: base + n + 20,
            file_offset: 0,
            flags: 5,
            path: String::new(),
            ..Default::default()
        }];
        store_regions(
            &db,
            "core",
            &mut Cursor::new(bytes),
            n,
            &headers,
            ManifestCoverage {
                mappings: &maps,
                gaps: &[],
            },
            None,
        )?;
        let rows=db.prepare("SELECT region_index,relative_offset,byte_length,status,source_offset FROM memory_extents ORDER BY region_index,relative_offset")?.query_map([],|row| Ok((row.get::<_,u64>(0)?,row.get::<_,u64>(1)?,row.get::<_,u64>(2)?,row.get::<_,String>(3)?,row.get::<_,Option<u64>>(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            rows,
            vec![
                (1, 0, CHUNK as u64, "stored".into(), Some(8)),
                (1, CHUNK as u64, 3, "zero".into(), Some(CHUNK as u64 + 8)),
                (1, n - 8, 8, "truncated".into(), Some(n)),
                (1, n, 13, "not_captured".into(), None),
                (2, 0, 4, "not_captured".into(), None),
                (3, 0, 7, "not_captured".into(), None)
            ]
        );
        let saved: Vec<u8> = db.query_row(
            "SELECT data FROM memory_extents WHERE status='stored'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(&saved[..3], &[7, 8, 9]);
        assert!(saved[3..].iter().all(|b| *b == 0));
        let partial: String =
            db.query_row("SELECT inventory_status FROM memory_sources", [], |r| {
                r.get(0)
            })?;
        assert_eq!(partial, "partial");
        assert!(db
            .execute(
                "INSERT INTO memory_extents VALUES('core',1,1,1,'zero',9,NULL)",
                []
            )
            .is_err());
        assert!(db
            .execute(
                "INSERT INTO memory_extents VALUES('core',2,5,1,'zero',9,NULL)",
                []
            )
            .is_err());
        Ok(())
    }

    #[test]
    fn manifest_preserves_exclusions_read_errors_and_unknown_gaps() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut bytes = [0u8; 123];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&120u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&100u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&3u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&3u64.to_le_bytes());
        bytes[120..].copy_from_slice(b"abc");
        std::fs::write(dir.path().join("test.core"), bytes)?;
        let path = dir.path().join("manifest.json");
        std::fs::write(
            &path,
            serde_json::to_vec(
                &serde_json::json!({"tool":"PodDump","schema":2,"processes":[{
                "pid":7,"starttime":13,"status":"partial","file":"test.core","details":{
                    "ranges":[{"start":100,"end":110,"selected":true},{"start":200,"end":220,"selected":false,"reason":"device_io_or_pfnmap"}],
                    "read_errors":[{"start":105,"end":108,"errno":5,"kind":"read_error"}]
                }}]}),
            )?,
        )?;
        let manifest = rrudrok_core::elf_core::load_pod_manifest_detailed(&path, &[], false)?;
        let target = &manifest.targets[0];
        let db = Connection::open_in_memory()?;
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE inputs(input_id TEXT PRIMARY KEY); INSERT INTO inputs VALUES('core'),('manifest');")?;
        db.execute_batch(include_str!("../sql/core_inventory.sql"))?;
        store(
            &db,
            Inputs::Capture,
            "core",
            &target.target_id,
            &target.core_path,
            Some(target),
            Some(("manifest", &manifest.memory_gaps[&target.target_id])),
        )?;
        drop(dir);
        let reported: Vec<(String, Option<i64>)> = db
            .prepare("SELECT reason,errno FROM memory_manifest_gaps ORDER BY entry_index")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        assert_eq!(
            reported,
            vec![
                ("device_io_or_pfnmap".into(), None),
                ("read_error".into(), Some(5))
            ]
        );
        let sums:Vec<(String,u64)>=db.prepare("SELECT status,sum(byte_length) FROM memory_extents GROUP BY status ORDER BY status")?.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        assert_eq!(
            sums,
            vec![
                ("not_captured".into(), 4),
                ("policy_excluded".into(), 20),
                ("read_error".into(), 3),
                ("stored".into(), 3)
            ]
        );
        Ok(())
    }

    #[test]
    fn reads_extended_count_and_retains_complete_header_prefix() -> Result<()> {
        let mut bytes = vec![0; 64 + 64 + 56 + 7];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[16..18].copy_from_slice(&4u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
        bytes[32..40].copy_from_slice(&128u64.to_le_bytes());
        bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[64 + 44..64 + 48].copy_from_slice(&2u32.to_le_bytes());
        bytes[128..132].copy_from_slice(&1u32.to_le_bytes());
        let mut file = tempfile::tempfile()?;
        file.write_all(&bytes)?;
        file.rewind()?;
        let hdr = program_headers(&mut file, bytes.len() as u64)?;
        assert!(hdr.truncated);
        assert_eq!(hdr.declared, 2);
        assert_eq!(hdr.entries.len(), 1);
        assert_eq!(hdr.entries[0].filesz, 0);
        assert_eq!(hdr.entries[0].index, 0);
        Ok(())
    }
}
