//! Schema v12 streaming ingestion, compact binary storage, attribution enrichment, atomic sealing, and cluster consolidation.

use crate::core_inventory::{self, ProgramHeader};
use crate::elf_notes::{self, DecodedField};
use crate::kernel_inventory::{self, decode_cbpf_summary};
use crate::observations::Inputs;
use crate::result_store;
use crate::writer::{SingleNodeWriteSummary, WriteParams};
use anyhow::{ensure, Context, Result};
use memmap2::Mmap;
use rrudrok_core::capture::{DumpCase, RangeStatus};
use rrudrok_core::elf_core::{
    normalize_file_byte_ranges, FileByteRange, ManifestMemoryGap, PodTarget,
};
use rrudrok_kernel::processes::is_kvaddr;
use rrudrok_kernel::KernelAnalysisReport;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

pub const SCHEMA_V12: &str = include_str!("../sql/schema_v12.sql");
const CHUNK: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct ProcessAttributionCandidate {
    pub(crate) target_id: String,
    pub(crate) candidate_key: String,
    pub(crate) host_pid: i64,
    pub(crate) core_starttime_ticks: Option<i64>,
    pub(crate) kernel_process_key: Option<String>,
    pub(crate) kernel_starttime_ticks: Option<i64>,
    pub(crate) task_address: Option<String>,
    pub(crate) candidate_status: &'static str,
    pub(crate) basis: String,
}

pub(crate) fn deterministic_capture_id(
    node_name: &str,
    boot_id: &str,
    manifest_sha256: &str,
    image_size: u64,
) -> String {
    let mut h = Sha256::new();
    h.update(b"rrudrok:capture:v1\0");
    h.update(node_name.as_bytes());
    h.update(b"\0");
    h.update(boot_id.as_bytes());
    h.update(b"\0");
    h.update(manifest_sha256.as_bytes());
    h.update(b"\0");
    h.update(image_size.to_le_bytes());
    format!("cap:{}", &hex::encode(h.finalize())[..24])
}

pub(crate) fn parse_timestamp_ns(raw: Option<&str>) -> Option<i64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let v = s.parse::<u128>().ok()?;
        let ns = match s.len() {
            1..=10 => v.checked_mul(1_000_000_000)?,
            11..=13 => v.checked_mul(1_000_000)?,
            14..=16 => v.checked_mul(1_000)?,
            _ => v,
        };
        return i64::try_from(ns).ok();
    }
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .and_then(|dt| dt.timestamp_nanos_opt())
}

pub(crate) fn capture_time_skew(
    core_start: Option<i64>,
    core_end: Option<i64>,
    lime_start: Option<i64>,
    lime_end: Option<i64>,
) -> (&'static str, Option<i64>) {
    let (Some(cs0), Some(ls0)) = (core_start, lime_start) else {
        return ("timestamp_missing", None);
    };
    let ce0 = core_end.unwrap_or(cs0);
    let le0 = lime_end.unwrap_or(ls0);
    let (cs, ce) = (cs0.min(ce0), cs0.max(ce0));
    let (ls, le) = (ls0.min(le0), ls0.max(le0));
    if cs <= le && ls <= ce {
        ("overlapping", Some(0))
    } else if ce < ls {
        ("core_before_lime", ls.checked_sub(ce))
    } else {
        ("lime_before_core", cs.checked_sub(le))
    }
}

pub(crate) fn init_v12_catalog(db_path: &Path) -> Result<Connection> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(db_path)
        .with_context(|| format!("Cannot create v12 catalog at {}", db_path.display()))?;
    let conn = Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY;",
    )?;
    conn.execute_batch(SCHEMA_V12)?;
    Ok(conn)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_physical_to_v12(
    db: &Connection,
    node_id: &str,
    run_id: &str,
    case: &DumpCase,
    started_at: Option<&str>,
    ended_at: Option<&str>,
    sha: &str,
    size: u64,
    cap_status: &str,
) -> Result<()> {
    let start_ns = parse_timestamp_ns(started_at);
    let end_ns = parse_timestamp_ns(ended_at);
    let mut partial = false;
    db.execute(
        "INSERT OR REPLACE INTO inputs(
            node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
            captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
            clock_domain, capture_status, address_space, target_id, inventory_status, inventory_detail
        ) VALUES (?1, 'lime:primary', ?2, 'kernel_lime', ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'wall_realtime_ns', ?10, 'physical', NULL, 'complete', ?11)",
        params![
            node_id,
            run_id,
            case.image_path.to_string_lossy().as_ref(),
            sha,
            size as i64,
            started_at,
            ended_at,
            start_ns,
            end_ns,
            cap_status,
            "Inventory of declared LiME ranges; addresses outside the recorded ranges have no evidence.",
        ],
    )?;

    let mut ins_region = db.prepare_cached(
        "INSERT INTO memory_regions(node_id,input_id,region_index,start_address,end_address,byte_length,file_offset,file_size,flags,region_kind,parse_issue)
         VALUES(?1,'lime:primary',?2,?3,?4,?5,?6,?7,NULL,?8,NULL)",
    )?;
    let mut ins_extent = db.prepare_cached(
        "INSERT INTO memory_extents(node_id,input_id,region_index,relative_offset,byte_length,status,encoding,source_offset,data)
         VALUES(?1,'lime:primary',?2,?3,?4,?5,?6,?7,?8)",
    )?;

    for (i, r) in case.ranges.iter().enumerate() {
        let len = r
            .end
            .checked_sub(r.start)
            .context("Invalid physical range")?;
        ensure!(len > 0, "Empty LiME range at {:#x}", r.start);
        let selected = r.status == RangeStatus::Selected;
        let start_hex = format!("{:016x}", r.start);
        let end_hex = format!("{:016x}", r.end - 1);
        ins_region.execute(params![
            node_id,
            i as i64,
            start_hex,
            end_hex,
            len as i64,
            r.payload_offset.map(|v| v as i64),
            selected.then_some(len as i64),
            format!("lime_{}", r.status.as_str()),
        ])?;
        if !selected {
            let status = if r.status == RangeStatus::OutsideRecordedRam {
                "unavailable"
            } else {
                r.status.as_str()
            };
            ins_extent.execute(params![
                node_id,
                i as i64,
                0i64,
                len as i64,
                status,
                "raw",
                Option::<i64>::None,
                Option::<&[u8]>::None,
            ])?;
            continue;
        }
        let mut pos = 0u64;
        while pos < len {
            let addr = r.start + pos;
            let mut n = (len - pos).min(CHUNK as u64) as usize;
            let source_offset = r.payload_offset.and_then(|o| o.checked_add(pos));
            let bytes = kernel_inventory::readable_prefix(case, addr, n);
            let (status, encoding, owned_data): (&str, &str, Option<Vec<u8>>) =
                match (bytes, source_offset) {
                    (Some(b), Some(_)) if b.iter().all(|&v| v == 0) => {
                        n = b.len();
                        ("zero", "raw", None)
                    }
                    (Some(b), Some(_)) => {
                        n = b.len();
                        let (enc, payload) = result_store::pack_payload(b);
                        ("stored", enc, Some(payload))
                    }
                    _ => {
                        partial = true;
                        n = n.min(4096 - (addr % 4096) as usize);
                        ("read_error", "raw", None)
                    }
                };
            ins_extent.execute(params![
                node_id,
                i as i64,
                pos as i64,
                n as i64,
                status,
                encoding,
                source_offset.map(|v| v as i64),
                owned_data.as_deref(),
            ])?;
            pos += n as u64;
        }
    }

    if partial || case.ranges.is_empty() || case.observed_offsets.is_some() {
        let (status, reason) = if partial {
            (
                "partial",
                "Some declared LiME bytes or original source offsets could not be recovered",
            )
        } else if case.ranges.is_empty() {
            (
                "unavailable",
                "The capture contains no recorded physical ranges",
            )
        } else {
            (
                "partial",
                "Legacy observations preserve the retained physical spans but do not supply the original range ledger",
            )
        };
        db.execute(
            "UPDATE inputs SET inventory_status=?1, inventory_detail=?2 WHERE node_id=?3 AND input_id='lime:primary'",
            params![status, reason, node_id],
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_core_to_v12(
    db: &Connection,
    node_id: &str,
    run_id: &str,
    inputs: Inputs<'_>,
    id: &str,
    target: &str,
    input_kind: &str,
    path: &Path,
    sha: &str,
    size: u64,
    started_at: Option<&str>,
    ended_at: Option<&str>,
    cap_status: &str,
    pod: Option<&PodTarget>,
    manifest_gaps: Option<(&str, &[ManifestMemoryGap])>,
    next_note_id: &mut i64,
) -> Result<()> {
    let start_ns = parse_timestamp_ns(started_at);
    let end_ns = parse_timestamp_ns(ended_at);
    db.execute(
        "INSERT OR REPLACE INTO inputs(
            node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes,
            captured_started_at, captured_ended_at, capture_started_ns, capture_ended_ns,
            clock_domain, capture_status, address_space, target_id, inventory_status, inventory_detail
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'wall_realtime_ns', ?12, 'process_virtual', ?13, 'complete', NULL)",
        params![
            node_id,
            id,
            run_id,
            input_kind,
            path.to_string_lossy().as_ref(),
            sha,
            size as i64,
            started_at,
            ended_at,
            start_ns,
            end_ns,
            cap_status,
            target,
        ],
    )?;

    let gaps = if let Some((manifest_id, gaps)) = manifest_gaps {
        let mut add = db.prepare_cached(
            "INSERT INTO memory_manifest_gaps(node_id,input_id,manifest_input_id,entry_index,start_address,byte_length,status,reason,errno)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        )?;
        for (index, gap) in gaps.iter().enumerate() {
            add.execute(params![
                node_id,
                id,
                manifest_id,
                index as i64,
                format!("{:016x}", gap.start),
                (gap.end - gap.start) as i64,
                gap.status,
                gap.reason,
                gap.errno,
            ])?;
        }
        gaps
    } else {
        &[]
    };
    let mappings = pod
        .map(|p| p.manifest_mappings.as_slice())
        .unwrap_or_default();

    let set_status = |status: &str, detail: &str| -> Result<()> {
        db.execute(
            "UPDATE inputs SET inventory_status=?1, inventory_detail=?2 WHERE node_id=?3 AND input_id=?4",
            params![status, detail, node_id, id],
        )?;
        Ok(())
    };

    match inputs {
        Inputs::Capture => {
            let opened = (|| -> Result<_> {
                let mut file = File::open(path)?;
                let len = file.metadata()?.len();
                let headers = core_inventory::program_headers(&mut file, len)?;
                Ok((file, len, headers))
            })();
            let (mut file, len, headers) = match opened {
                Ok(v) => v,
                Err(error) => return set_status("unavailable", &format!("{error:#}")),
            };
            let initial_issue = headers
                .truncated
                .then_some("Truncated program header table");
            write_core_regions_v12(
                db,
                node_id,
                id,
                target,
                &mut file,
                len,
                &headers,
                mappings,
                gaps,
                initial_issue,
            )?;
            write_core_notes_v12(
                db,
                node_id,
                id,
                target,
                &mut file,
                len,
                headers.machine,
                &headers.entries,
                next_note_id,
            )?;
        }
        Inputs::Observations { .. } => {
            let Some(pod) = pod else {
                return set_status("unavailable", "Legacy archive has no daemon Core layout");
            };
            let core = match inputs.core(pod) {
                Ok(c) => c,
                Err(error) => return set_status("unavailable", &format!("{error:#}")),
            };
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
            let headers = core_inventory::ProgramHeaders {
                declared: entries.len() as u64,
                entries,
                truncated: false,
                machine: 0,
            };
            write_core_regions_v12(
                db,
                node_id,
                id,
                target,
                &mut Cursor::new(&core.map[..]),
                core.map.len() as u64,
                &headers,
                mappings,
                gaps,
                Some("Legacy archive supplies decoded PT_LOAD layout and retained bytes; original headers and notes unavailable"),
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_core_regions_v12(
    db: &Connection,
    node_id: &str,
    id: &str,
    target: &str,
    reader: &mut (impl Read + Seek),
    len: u64,
    headers: &core_inventory::ProgramHeaders,
    mappings: &[rrudrok_core::elf_core::MappingInfo],
    gaps: &[ManifestMemoryGap],
    initial_issue: Option<&str>,
) -> Result<()> {
    let mut ins_region = db.prepare_cached(
        "INSERT INTO memory_regions(node_id,input_id,region_index,start_address,end_address,byte_length,file_offset,file_size,flags,region_kind,parse_issue)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,NULL)",
    )?;
    let mut ins_extent = db.prepare_cached(
        "INSERT INTO memory_extents(node_id,input_id,region_index,relative_offset,byte_length,status,encoding,source_offset,data)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?;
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
            db.execute(
                "INSERT INTO diagnostics(node_id,id,entry_kind,engine_name,severity,code,target_id,message)
                 VALUES(?1,(SELECT coalesce(max(id),0)+1 FROM diagnostics WHERE node_id=?1),'diagnostic','memory_inventory','warning','invalid_load',?2,?3)",
                params![node_id, target, message],
            )?;
            issue.get_or_insert(message);
            continue;
        }
        let start_hex = format!("{:016x}", h.vaddr);
        let end_hex = if h.memsz > 0 {
            format!("{:016x}", h.vaddr + h.memsz - 1)
        } else {
            start_hex.clone()
        };
        ins_region.execute(params![
            node_id,
            id,
            h.index as i64,
            start_hex,
            end_hex,
            h.memsz as i64,
            h.offset as i64,
            h.filesz as i64,
            h.flags as i64,
            "elf_pt_load",
        ])?;
        if !mappings.is_empty() || !gaps.is_empty() {
            covered.push(FileByteRange {
                start: h.vaddr,
                end: h.vaddr.saturating_add(h.memsz),
            });
        }

        let file_bytes = h.filesz.min(len.saturating_sub(h.offset));
        let mut cursor = 0u64;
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
            let (status, enc, owned, taken) = match read {
                Ok(0) => ("truncated", "raw", None, file_bytes - cursor),
                Ok(n) if bytes[..n].iter().all(|b| *b == 0) => ("zero", "raw", None, n as u64),
                Ok(n) => {
                    let (enc, payload) = result_store::pack_payload(&bytes[..n]);
                    ("stored", enc, Some(payload), n as u64)
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    issue.get_or_insert_with(|| {
                        format!("Core read error at file offset {offset}: {error}")
                    });
                    (
                        "read_error",
                        "raw",
                        None,
                        (file_bytes - cursor).min(4096 - offset % 4096),
                    )
                }
            };
            if status == "truncated" {
                issue.get_or_insert_with(|| "Core ended before the declared file size".into());
            }
            ins_extent.execute(params![
                node_id,
                id,
                h.index as i64,
                cursor as i64,
                taken as i64,
                status,
                enc,
                offset as i64,
                owned.as_deref(),
            ])?;
            cursor += taken;
            seek_needed = status == "read_error";
        }
        if file_bytes < h.filesz {
            ins_extent.execute(params![
                node_id,
                id,
                h.index as i64,
                file_bytes as i64,
                (h.filesz - file_bytes) as i64,
                "truncated",
                "raw",
                (h.offset + file_bytes) as i64,
                Option::<&[u8]>::None,
            ])?;
            issue
                .get_or_insert_with(|| "PT_LOAD data extends past the end of the Core file".into());
        }
        if h.filesz < h.memsz {
            ins_extent.execute(params![
                node_id,
                id,
                h.index as i64,
                h.filesz as i64,
                (h.memsz - h.filesz) as i64,
                "not_captured",
                "raw",
                Option::<i64>::None,
                Option::<&[u8]>::None,
            ])?;
            issue.get_or_insert_with(|| "PT_LOAD memory has no corresponding file bytes".into());
        }
    }

    let load_ranges = normalize_file_byte_ranges(&covered);
    let mut gap_index = headers.declared;
    let mut annotated = Vec::new();
    let mut put_gap =
        |index: u64, range: FileByteRange, flags: Option<u32>, status: &str| -> Result<()> {
            let length = range.end - range.start;
            let start_hex = format!("{:016x}", range.start);
            let end_hex = if length > 0 {
                format!("{:016x}", range.end - 1)
            } else {
                start_hex.clone()
            };
            ins_region.execute(params![
                node_id,
                id,
                index as i64,
                start_hex,
                end_hex,
                length as i64,
                Option::<i64>::None,
                Option::<i64>::None,
                flags.map(|f| f as i64),
                "manifest_gap",
            ])?;
            ins_extent.execute(params![
                node_id,
                id,
                index as i64,
                0i64,
                length as i64,
                status,
                "raw",
                Option::<i64>::None,
                Option::<&[u8]>::None,
            ])?;
            Ok(())
        };
    for gap in gaps {
        for range in core_inventory::uncovered_ranges(gap.start, gap.end, &load_ranges) {
            put_gap(gap_index, range, gap.flags, &gap.status)?;
            gap_index += 1;
            annotated.push(range);
        }
        if gap.status == "read_error" {
            issue.get_or_insert_with(|| "PodDump recorded a memory read failure".into());
        }
    }
    let mut known = load_ranges;
    known.extend(annotated);
    let known = normalize_file_byte_ranges(&known);
    let explicit_end = gap_index;
    for m in mappings {
        for range in core_inventory::uncovered_ranges(m.start, m.end, &known) {
            put_gap(gap_index, range, Some(m.flags), "not_captured")?;
            gap_index += 1;
        }
    }
    if gap_index > explicit_end {
        issue.get_or_insert_with(|| {
            "Selected manifest mappings include ranges without a PT_LOAD".into()
        });
    }
    if let Some(issue) = issue {
        db.execute(
            "UPDATE inputs SET inventory_status='partial', inventory_detail=?1 WHERE node_id=?2 AND input_id=?3",
            params![issue, node_id, id],
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn write_core_notes_v12(
    db: &Connection,
    node_id: &str,
    input: &str,
    target: &str,
    file: &mut File,
    file_len: u64,
    machine: u16,
    entries: &[ProgramHeader],
    next_note_id: &mut i64,
) -> Result<()> {
    if !entries.iter().any(|h| h.kind == 4) {
        return Ok(());
    }
    let map = unsafe { Mmap::map(&*file)? };
    let mut ins_region = db.prepare_cached(
        "INSERT INTO memory_regions(node_id,input_id,region_index,start_address,end_address,byte_length,file_offset,file_size,flags,region_kind,parse_issue)
         VALUES(?1,?2,?3,'0000000000000000','0000000000000000',?4,?5,?6,?7,'elf_pt_note',NULL)",
    )?;
    let mut ins_extent = db.prepare_cached(
        "INSERT INTO memory_extents(node_id,input_id,region_index,relative_offset,byte_length,status,encoding,source_offset,data)
         VALUES(?1,?2,?3,?4,?5,'stored',?6,?7,?8)",
    )?;
    let mut ins_note = db.prepare_cached(
        "INSERT INTO elf_notes(node_id,note_id,input_id,segment_index,ordinal,header_offset,owner,note_type,kind,descriptor_offset,descriptor_size,decode_state,fields_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
    )?;
    let mut ins_thread = db.prepare_cached(
        "INSERT INTO elf_threads(node_id,note_id,tid,instruction_va,stack_va,links_json) VALUES(?1,?2,?3,?4,?5,'{}')",
    )?;
    let mut ins_map = db.prepare_cached(
        "INSERT INTO elf_file_mappings(node_id,note_id,ordinal,descriptor_offset,start_va,end_va,page_offset,path,path_offset)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?;

    for header in entries.iter().filter(|h| h.kind == 4) {
        if header
            .offset
            .checked_add(header.filesz)
            .is_none_or(|end| end > i64::MAX as u64)
        {
            db.execute(
                "INSERT INTO diagnostics(node_id,id,entry_kind,engine_name,severity,code,target_id,message)
                 VALUES(?1,(SELECT coalesce(max(id),0)+1 FROM diagnostics WHERE node_id=?1),'diagnostic','memory_inventory','warning','invalid_note_segment',?2,?3)",
                params![node_id, target, format!("Invalid PT_NOTE geometry at program header {}", header.index)],
            )?;
            db.execute(
                "UPDATE inputs SET inventory_status='partial', inventory_detail=coalesce(inventory_detail,'Invalid PT_NOTE geometry') WHERE node_id=?1 AND input_id=?2",
                params![node_id, input],
            )?;
            continue;
        }
        let have = header
            .filesz
            .min(file_len.min(map.len() as u64).saturating_sub(header.offset));
        let data = if have > 0 {
            &map[header.offset as usize..(header.offset + have) as usize]
        } else {
            &[]
        };
        ins_region.execute(params![
            node_id,
            input,
            header.index as i64,
            header.filesz as i64,
            header.offset as i64,
            have as i64,
            header.flags as i64,
        ])?;
        for (idx, chunk) in data.chunks(CHUNK).enumerate() {
            let rel = (idx * CHUNK) as u64;
            let (enc, payload) = result_store::pack_payload(chunk);
            ins_extent.execute(params![
                node_id,
                input,
                header.index as i64,
                rel as i64,
                chunk.len() as i64,
                enc,
                (header.offset + rel) as i64,
                payload,
            ])?;
        }

        let mut cursor = 0usize;
        let mut ordinal = 0usize;
        let mut parse_issue = None;
        while cursor < data.len() {
            let tail = &data[cursor..];
            if tail.len() < 12 {
                parse_issue = Some("incomplete_note_header");
                break;
            }
            let name_size = elf_notes::word(tail, 0, 4) as usize;
            let desc_size = elf_notes::word(tail, 4, 4) as usize;
            let ty = elf_notes::word(tail, 8, 4);
            let desc_start = 12 + name_size.next_multiple_of(4);
            let next = desc_start + desc_size.next_multiple_of(4);
            if next > tail.len() {
                parse_issue = Some("incomplete_note_record");
                break;
            }
            let owner = &tail[12..12 + name_size];
            let kind = elf_notes::note_kind(owner, ty, machine);
            let owner_label = (owner.len() <= 256)
                .then(|| String::from_utf8_lossy(owner.strip_suffix(&[0]).unwrap_or(owner)));
            let decoded =
                elf_notes::decode_note_descriptor(kind, &tail[desc_start..desc_start + desc_size]);
            let fields_json = serde_json::to_string(
                &decoded
                    .fields
                    .iter()
                    .map(|f: &DecodedField| {
                        json!({
                            "descriptor_offset": f.descriptor_offset,
                            "name": f.name,
                            "encoding": f.encoding,
                            "value": f.value,
                            "byte_length": f.byte_length,
                        })
                    })
                    .collect::<Vec<_>>(),
            )?;
            let note_id = *next_note_id;
            *next_note_id += 1;
            ins_note.execute(params![
                node_id,
                note_id,
                input,
                header.index as i64,
                ordinal as i64,
                (header.offset + cursor as u64) as i64,
                owner_label,
                ty as i64,
                kind,
                (header.offset + (cursor + desc_start) as u64) as i64,
                desc_size as i64,
                decoded.decode_state,
                fields_json,
            ])?;
            if let Some((tid, rip, rsp)) = decoded.thread_pos {
                ins_thread.execute(params![node_id, note_id, tid as i64, &rip[..], &rsp[..]])?;
            }
            for m in &decoded.file_mappings {
                ins_map.execute(params![
                    node_id,
                    note_id,
                    m.ordinal as i64,
                    m.descriptor_offset as i64,
                    &m.start_va[..],
                    &m.end_va[..],
                    m.page_offset,
                    &m.path[..],
                    m.path_offset as i64,
                ])?;
            }
            ordinal += 1;
            cursor += next;
        }
        let issue = if have < header.filesz {
            Some("truncated_segment")
        } else {
            parse_issue
        };
        if let Some(reason) = issue {
            db.execute(
                "UPDATE memory_regions SET parse_issue=?1 WHERE node_id=?2 AND input_id=?3 AND region_index=?4",
                params![reason, node_id, input, header.index as i64],
            )?;
            db.execute(
                "UPDATE inputs SET inventory_status='partial', inventory_detail=coalesce(inventory_detail,?1) WHERE node_id=?2 AND input_id=?3",
                params![reason, node_id, input],
            )?;
        }
    }
    Ok(())
}

/// Collect whole kernel structure instances into compact binary LZ4 storage (eliminating 50–150 MiB JSON duplication).
pub(crate) fn collect_v12_structures(
    db: &Connection,
    node_id: &str,
    report: &KernelAnalysisReport,
) -> Result<()> {
    let kernel = &report.kernel;
    let mut roots: BTreeMap<&str, BTreeSet<u64>> = BTreeMap::new();
    for p in &report.processes {
        if let Ok(a) = u64::from_str_radix(p.task_address.trim_start_matches("0x"), 16) {
            if is_kvaddr(a) {
                roots.entry("task_struct").or_default().insert(a);
            }
        }
    }
    for f in &report.fds {
        if let Ok(a) = u64::from_str_radix(f.file_address.trim_start_matches("0x"), 16) {
            if is_kvaddr(a) {
                roots.entry("file").or_default().insert(a);
            }
        }
        if let Some(ino) = &f.inode_address {
            if let Ok(a) = u64::from_str_radix(ino.trim_start_matches("0x"), 16) {
                if is_kvaddr(a) {
                    roots.entry("inode").or_default().insert(a);
                }
            }
        }
    }
    for s in &report.network.sockets {
        if let Ok(a) = u64::from_str_radix(s.sock_address.trim_start_matches("0x"), 16) {
            if is_kvaddr(a) {
                roots.entry("sock").or_default().insert(a);
            }
        }
    }

    let mut ins_layout = db.prepare_cached(
        "INSERT INTO kernel_type_layouts(node_id,layout_id,type_key,abi,layout_digest,size_bits,byte_order,members_json)
         VALUES(?1,?2,?3,'linux-x86_64',?4,?5,'little',?6)",
    )?;
    let mut ins_struct = db.prepare_cached(
        "INSERT OR REPLACE INTO kernel_structures(node_id,type_key,address_be,layout_id,available_bytes,encoding,instance_bytes,present_bits,source_fragments_json)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
    )?;

    let mut next_layout_id = 1i64;
    for (name, addresses) in roots {
        let Some(ty) = kernel.isf.user_types.get(name) else {
            continue;
        };
        ensure!(ty.size <= 16 * 1024 * 1024, "Invalid kernel structure size");
        let mut members = Vec::with_capacity(ty.fields.len());
        let mut member_sig = BTreeMap::new();
        for (member, f) in &ty.fields {
            let bits = kernel.isf.bitfield_info(name, member);
            let offset = f.offset * 8 + bits.map_or(0, |(_, pos, _)| u64::from(pos));
            let width = bits
                .map(|(_, _, w)| u64::from(w))
                .or_else(|| kernel.isf.field_type_size(f).and_then(|n| n.checked_mul(8)))
                .filter(|w| offset.checked_add(*w).is_some_and(|n| n <= ty.size * 8));
            let desc = f.type_info.to_string();
            member_sig.insert(member.clone(), (offset, width, desc.clone()));
            members.push(json!({
                "member": member,
                "bit_offset": offset,
                "bit_width": width,
                "type_desc": desc,
            }));
        }
        let digest = Sha256::digest(serde_json::to_vec(&json!([name, ty.size, member_sig]))?);
        let layout_id = next_layout_id;
        next_layout_id += 1;
        ins_layout.execute(params![
            node_id,
            layout_id,
            name,
            &digest[..],
            (ty.size * 8) as i64,
            serde_json::to_string(&members)?,
        ])?;

        let sz = ty.size as usize;
        let bitset_len = sz.div_ceil(8);
        for address in addresses {
            let mut bytes = vec![0u8; sz];
            let mut present_bits = vec![0u8; bitset_len];
            let mut fragments = Vec::new();
            let mut pos = 0u64;
            let mut got = 0u64;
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
                        bytes[pos as usize..(pos + n) as usize].copy_from_slice(data);
                        for byte_idx in pos as usize..(pos + n) as usize {
                            present_bits[byte_idx >> 3] |= 1u8 << (byte_idx & 7);
                        }
                        fragments
                            .push(json!({"instance_offset": pos, "length": n, "lime_offset": off}));
                        got += n;
                    }
                }
                pos += n;
            }
            let (enc, payload) = result_store::pack_payload(&bytes);
            ins_struct.execute(params![
                node_id,
                name,
                &address.to_be_bytes()[..],
                layout_id,
                got as i64,
                enc,
                payload,
                present_bits,
                serde_json::to_string(&fragments)?,
            ])?;
        }
    }
    Ok(())
}

/// Populate node- and execution-safe socket owners (including multi-owner shared sockets) and packet filter inventory.
pub(crate) fn populate_v12_socket_owners_and_filters(
    v12: &Connection,
    node_id: &str,
    kernel_report: &KernelAnalysisReport,
) -> Result<()> {
    // 1. Collect exact FD -> socket relationships alongside processes for `socket_process_owners`.
    struct FdOwnerInfo {
        fd_row_id: i64,
        process_key: String,
        host_pid: i64,
        starttime_ticks: Option<i64>,
        fd: i64,
        file_address: String,
        pod_uid: Option<String>,
    }
    let mut fds_by_sock: HashMap<String, Vec<FdOwnerInfo>> = HashMap::new();
    {
        let mut stmt = v12.prepare(
            "SELECT k.id, k.sk_address, k.process_key, p.host_pid, p.starttime_ticks, k.fd, k.file_address, p.pod_uid
             FROM kernel_fds k
             JOIN processes p ON p.node_id = k.node_id AND p.process_key = k.process_key
             WHERE k.node_id = ?1 AND k.sk_address IS NOT NULL",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            let sk: String = r.get(1)?;
            let norm = norm_addr_hex(&sk);
            fds_by_sock.entry(norm).or_default().push(FdOwnerInfo {
                fd_row_id: r.get(0)?,
                process_key: r.get(2)?,
                host_pid: r.get(3)?,
                starttime_ticks: r.get(4)?,
                fd: r.get(5)?,
                file_address: r.get(6)?,
                pod_uid: r.get(7)?,
            });
        }
    }

    type ProcSummary = (String, Option<i64>, Option<String>);
    struct PrimarySocketOwner {
        process_key: Option<String>,
        host_pid: i64,
        fd: Option<i64>,
        pod_uid: Option<String>,
    }
    struct SocketFilterFieldRead {
        status: String,
        target_address: Option<String>,
    }

    let mut proc_by_pid: HashMap<i64, Vec<ProcSummary>> = HashMap::new();
    {
        let mut stmt = v12.prepare(
            "SELECT host_pid, process_key, starttime_ticks, pod_uid FROM processes WHERE node_id = ?1 ORDER BY host_pid, process_key",
        )?;
        let mut rows = stmt.query([node_id])?;
        while let Some(r) = rows.next()? {
            proc_by_pid
                .entry(r.get(0)?)
                .or_default()
                .push((r.get(1)?, r.get(2)?, r.get(3)?));
        }
    }

    let mut ins_owner = v12.prepare_cached(
        "INSERT OR IGNORE INTO socket_process_owners(
            node_id, socket_id, owner_key, sock_address, process_key, host_pid, starttime_ticks,
            fd, fd_row_id, file_address, pod_uid, ownership_kind, ownership_status, basis
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?;
    let mut ins_filter = v12.prepare_cached(
        "INSERT OR REPLACE INTO kernel_socket_filters(
            node_id, socket_id, sock_address, sk_filter_status, filter_presence, sk_filter_address, bpf_prog_address,
            filter_kind, prog_type, prog_id, prog_tag_hex, jited, jited_len, converted_insn_len,
            orig_fprog_address, orig_insn_len, orig_filter_address, orig_bytecode_byte_len,
            orig_bytecode_pa, orig_bytecode_source_offset, orig_bytecode_hex, orig_bytecode_sha256,
            bytecode_status, decoded_summary, owner_count, primary_process_key, primary_host_pid,
            primary_fd, primary_pod_uid, interpretation_limit
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)",
    )?;

    let mut q_field = v12.prepare_cached(
        "SELECT status, value_text, hex(inline_bytes), target_type, target_address
         FROM kernel_field_reads WHERE node_id=?1 AND owner_type=?2 AND owner_address=?3 AND member=?4",
    )?;
    let mut q_span = v12.prepare_cached(
        "SELECT physical_address, source_offset, byte_length FROM kernel_field_spans
         WHERE node_id=?1 AND owner_type=?2 AND owner_address=?3 AND member=?4 ORDER BY relative_offset",
    )?;

    let mut sock_rows: Vec<(i64, String, Option<String>)> = Vec::new();
    {
        let mut s = v12.prepare(
            "SELECT id, sock_address, owner_pids_json FROM kernel_socket_entries
             WHERE node_id = ?1 AND socket_lifecycle = 'live' AND sock_address IS NOT NULL ORDER BY id",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            sock_rows.push((r.get(0)?, r.get(1)?, r.get(2)?));
        }
    }

    for (socket_id, sock_address, owners_json) in sock_rows {
        let sock_norm = norm_addr_hex(&sock_address);
        let fd_owners = fds_by_sock.get(&sock_norm);
        let mut seen_pids = HashSet::new();
        let mut distinct_procs = BTreeSet::new();
        let mut primary: Option<PrimarySocketOwner> = None;

        if let Some(list) = fd_owners {
            for item in list {
                distinct_procs.insert(&item.process_key);
                seen_pids.insert(item.host_pid);
            }
            let status = if list.len() > 1 || distinct_procs.len() > 1 {
                "shared_socket"
            } else {
                "exclusive"
            };
            for item in list {
                if primary.is_none() {
                    primary = Some(PrimarySocketOwner {
                        process_key: Some(item.process_key.clone()),
                        host_pid: item.host_pid,
                        fd: Some(item.fd),
                        pod_uid: item.pod_uid.clone(),
                    });
                }
                let owner_key = format!("fd:{}:{}", item.process_key, item.fd);
                ins_owner.execute(params![
                    node_id,
                    socket_id,
                    owner_key,
                    sock_address,
                    item.process_key,
                    item.host_pid,
                    item.starttime_ticks,
                    item.fd,
                    item.fd_row_id,
                    item.file_address,
                    item.pod_uid,
                    "fd_table",
                    status,
                    if status == "shared_socket" {
                        "multiple FDs or processes share this kernel sock address in LiME FD tables"
                    } else {
                        "single FD table entry references this kernel sock address"
                    },
                ])?;
            }
        }

        let fallback_pids: Vec<i64> = owners_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<Vec<i64>>(j).ok())
            .unwrap_or_default();
        let owner_count = if let Some(list) = fd_owners {
            let extra = fallback_pids
                .iter()
                .filter(|p| !seen_pids.contains(p))
                .count();
            list.len() + extra
        } else {
            fallback_pids.len()
        };
        for pid in fallback_pids {
            if seen_pids.contains(&pid) {
                continue;
            }
            let matches = proc_by_pid.get(&pid);
            let single = matches.filter(|v| v.len() == 1).map(|v| &v[0]);
            if primary.is_none() {
                primary = Some(PrimarySocketOwner {
                    process_key: single.map(|(pk, _, _)| pk.clone()),
                    host_pid: pid,
                    fd: None,
                    pod_uid: single.and_then(|(_, _, u)| u.clone()),
                });
            }
            ins_owner.execute(params![
                node_id,
                socket_id,
                format!("pid:{pid}"),
                sock_address,
                single.map(|(pk, _, _)| pk.as_str()),
                pid,
                single.and_then(|(_, st, _)| *st),
                Option::<i64>::None,
                Option::<i64>::None,
                Option::<String>::None,
                single.and_then(|(_, _, u)| u.as_deref()),
                "pid_list_fallback",
                "pid_candidate_only",
                "derived from socket owner PID list without direct kernel_fds row match",
            ])?;
        }

        // Build `kernel_socket_filters` row separating existence vs kind vs bytecode & limit.
        let sk_read: Option<SocketFilterFieldRead> = q_field
            .query_row(params![node_id, "sock", sock_norm, "sk_filter"], |r| {
                Ok(SocketFilterFieldRead {
                    status: r.get(0)?,
                    target_address: r.get(4)?,
                })
            })
            .optional()?;

        let (sk_filter_status, filter_presence, sk_filter_addr) = match sk_read {
            None => (
                "layout_missing".to_string(),
                "layout_missing",
                None::<String>,
            ),
            Some(r) if r.status != "observed" => {
                let pres = match r.status.as_str() {
                    "layout_missing" | "unsupported_layout" => "layout_missing",
                    _ => "unreadable",
                };
                (r.status, pres, r.target_address)
            }
            Some(r) if r.target_address.as_deref() == Some("0000000000000000") => {
                (r.status, "none", None)
            }
            Some(SocketFilterFieldRead {
                status: st,
                target_address: Some(ta),
            }) => {
                let valid = u64::from_str_radix(&ta, 16).ok().is_some_and(is_kvaddr);
                if valid {
                    (st, "attached", Some(ta))
                } else {
                    (st, "invalid_pointer", Some(ta))
                }
            }
            Some(SocketFilterFieldRead {
                status: st,
                target_address: None,
            }) => (st, "unreadable", None),
        };

        let mut bpf_prog_addr: Option<String> = None;
        let mut filter_kind = "none";
        let mut prog_type: Option<i64> = None;
        let mut prog_id: Option<i64> = None;
        let mut prog_tag_hex: Option<String> = None;
        let mut jited: Option<i64> = None;
        let mut jited_len: Option<i64> = None;
        let mut converted_insn_len: Option<i64> = None;
        let mut orig_fprog_addr: Option<String> = None;
        let mut orig_insn_len: Option<i64> = None;
        let mut orig_filter_addr: Option<String> = None;
        let mut orig_bytecode_byte_len: Option<i64> = None;
        let mut orig_bytecode_pa: Option<String> = None;
        let mut orig_bytecode_source_offset: Option<i64> = None;
        let mut orig_bytecode_hex: Option<String> = None;
        let mut orig_bytecode_sha256: Option<String> = None;
        let mut bytecode_status = "not_applicable";
        let mut decoded_summary: Option<String> = None;

        if filter_presence == "attached" {
            filter_kind = "unknown";
            if let Some(ref skf) = sk_filter_addr {
                bpf_prog_addr = q_field
                    .query_row(params![node_id, "sk_filter", skf, "prog"], |r| {
                        Ok(if r.get::<_, String>(0)? == "observed" {
                            r.get::<_, Option<String>>(4)?
                        } else {
                            None
                        })
                    })
                    .optional()?
                    .flatten()
                    .filter(|a| a != "0000000000000000");
            }
            if let Some(ref prog) = bpf_prog_addr {
                let read_num = |stmt: &mut rusqlite::Statement<'_>,
                                ty: &str,
                                addr: &str,
                                m: &str|
                 -> Result<Option<i64>> {
                    Ok(stmt
                        .query_row(params![node_id, ty, addr, m], |r| {
                            Ok(if r.get::<_, String>(0)? == "observed" {
                                r.get::<_, Option<String>>(1)?
                            } else {
                                None
                            })
                        })
                        .optional()?
                        .flatten()
                        .and_then(|s| s.parse::<i64>().ok()))
                };
                prog_type = read_num(&mut q_field, "bpf_prog", prog, "type")?;
                jited = read_num(&mut q_field, "bpf_prog", prog, "jited")?.map(|v| {
                    if v != 0 {
                        1
                    } else {
                        0
                    }
                });
                jited_len = read_num(&mut q_field, "bpf_prog", prog, "jited_len")?;
                converted_insn_len = read_num(&mut q_field, "bpf_prog", prog, "len")?;
                prog_tag_hex = q_field
                    .query_row(params![node_id, "bpf_prog", prog, "tag"], |r| {
                        Ok(if r.get::<_, String>(0)? == "observed" {
                            r.get::<_, Option<String>>(2)?
                        } else {
                            None
                        })
                    })
                    .optional()?
                    .flatten()
                    .filter(|s| !s.is_empty());

                if let Some(Some(aux)) = q_field
                    .query_row(params![node_id, "bpf_prog", prog, "aux"], |r| {
                        Ok(if r.get::<_, String>(0)? == "observed" {
                            r.get::<_, Option<String>>(4)?
                        } else {
                            None
                        })
                    })
                    .optional()?
                {
                    if aux != "0000000000000000" {
                        prog_id = read_num(&mut q_field, "bpf_prog_aux", &aux, "id")?;
                    }
                }

                let orig_ptr = q_field
                    .query_row(params![node_id, "bpf_prog", prog, "orig_prog"], |r| {
                        Ok(if r.get::<_, String>(0)? == "observed" {
                            r.get::<_, Option<String>>(4)?
                        } else {
                            None
                        })
                    })
                    .optional()?;
                match orig_ptr {
                    Some(Some(orig)) if orig != "0000000000000000" => {
                        filter_kind = "classic_cbpf";
                        orig_fprog_addr = Some(orig.clone());
                        orig_insn_len = read_num(&mut q_field, "sock_fprog_kern", &orig, "len")?;
                        orig_filter_addr = q_field
                            .query_row(params![node_id, "sock_fprog_kern", &orig, "filter"], |r| {
                                Ok(if r.get::<_, String>(0)? == "observed" {
                                    r.get::<_, Option<String>>(4)?
                                } else {
                                    None
                                })
                            })
                            .optional()?
                            .flatten();
                        let spans: Vec<(String, i64, i64)> = q_span
                            .query_map(
                                params![node_id, "sock_fprog_kern", &orig, "filter_insns"],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )?
                            .collect::<rusqlite::Result<_>>()?;
                        if let Some((first_pa, first_off, _)) = spans.first() {
                            orig_bytecode_pa = Some(format!("0x{first_pa}"));
                            orig_bytecode_source_offset = Some(*first_off);
                        }
                        if let (Some(n_insns), Some(ref f_addr)) =
                            (orig_insn_len, &orig_filter_addr)
                        {
                            if let Ok(f_va) = u64::from_str_radix(f_addr, 16) {
                                let blen = (n_insns.clamp(0, 4096) * 8) as usize;
                                orig_bytecode_byte_len = Some(blen as i64);
                                if blen > 0 && is_kvaddr(f_va) {
                                    match kernel_report.kernel.layer.read(f_va, blen) {
                                        Ok(raw) => {
                                            bytecode_status = "complete";
                                            orig_bytecode_sha256 =
                                                Some(hex::encode(Sha256::digest(&raw)));
                                            orig_bytecode_hex = Some(hex::encode(&raw));
                                            decoded_summary = Some(decode_cbpf_summary(&raw));
                                        }
                                        Err(_) => {
                                            bytecode_status = if spans.is_empty() {
                                                "unreadable"
                                            } else {
                                                "partial"
                                            };
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(Some(_zero)) => {
                        filter_kind = "ebpf";
                        bytecode_status = if jited == Some(1) {
                            "partial"
                        } else {
                            "unreadable"
                        };
                        decoded_summary = Some(format!(
                            "eBPF socket filter (prog_type={}, id={}, len={} insns, jited={}, jited_len={})",
                            prog_type.unwrap_or(-1),
                            prog_id.unwrap_or(-1),
                            converted_insn_len.unwrap_or(0),
                            jited.unwrap_or(0),
                            jited_len.unwrap_or(0)
                        ));
                    }
                    _ => {
                        if prog_type.is_some_and(|t| t > 0) {
                            filter_kind = "ebpf";
                        }
                        bytecode_status = "layout_missing";
                    }
                }
            }
        }

        let interpretation_limit = match (filter_presence, filter_kind) {
            ("none", _) => {
                "Observed sock.sk_filter = 0x0 in LiME; no kernel socket filter was attached at capture time."
            }
            ("attached", "classic_cbpf") => {
                "Existence: sk_filter pointer is non-null. Kind: classic cBPF (orig_prog -> sock_fprog_kern). Observed bytecode predicates show which packet offsets/constants match the filter, NOT automatic proof of malicious intent."
            }
            ("attached", "ebpf") => {
                "Existence: sk_filter pointer is non-null. Kind: eBPF (orig_prog is NULL); bytecode purpose requires eBPF instruction or JIT disassembly."
            }
            ("attached", _) => {
                "Existence: sk_filter pointer is non-null, but prog/orig_prog metadata was partial or unreadable in LiME."
            }
            ("unreadable", _) => {
                "sock.sk_filter could not be read completely from LiME (translation or capture gap); filter absence is NOT proven."
            }
            _ => {
                "sock.sk_filter layout or pointer could not be resolved from this ISF/capture."
            }
        };

        ins_filter.execute(params![
            node_id,
            socket_id,
            sock_address,
            sk_filter_status,
            filter_presence,
            sk_filter_addr.map(|a| format!("0x{a}")),
            bpf_prog_addr.map(|a| format!("0x{a}")),
            filter_kind,
            prog_type,
            prog_id,
            prog_tag_hex,
            jited,
            jited_len,
            converted_insn_len,
            orig_fprog_addr.map(|a| format!("0x{a}")),
            orig_insn_len,
            orig_filter_addr.map(|a| format!("0x{a}")),
            orig_bytecode_byte_len,
            orig_bytecode_pa,
            orig_bytecode_source_offset,
            orig_bytecode_hex,
            orig_bytecode_sha256,
            bytecode_status,
            decoded_summary,
            owner_count as i64,
            primary.as_ref().and_then(|p| p.process_key.clone()),
            primary.as_ref().map(|p| p.host_pid),
            primary.as_ref().and_then(|p| p.fd),
            primary.as_ref().and_then(|p| p.pod_uid.clone()),
            interpretation_limit,
        ])?;
    }
    Ok(())
}

fn norm_addr_hex(s: &str) -> String {
    let trimmed = s.trim_start_matches("0x").trim_start_matches("0X");
    format!("{trimmed:0>16}").to_ascii_lowercase()
}

pub(crate) fn link_v12_elf_execution(v12: &Connection, node_id: &str) -> Result<()> {
    #[derive(Default)]
    struct ThreadNoteLinks {
        files: Vec<Value>,
        code: Vec<Value>,
        go_stacks: Vec<i64>,
    }
    let mut links: HashMap<i64, ThreadNoteLinks> = HashMap::new();
    {
        let mut s = v12.prepare(
            "WITH positions AS (
                SELECT note_id, 'rip' AS reg, instruction_va AS addr FROM elf_threads WHERE node_id=?1
                UNION ALL
                SELECT note_id, 'rsp' AS reg, stack_va AS addr FROM elf_threads WHERE node_id=?1
            )
            SELECT t.note_id, t.reg, m.note_id, m.ordinal
            FROM positions t
            JOIN elf_notes n ON n.node_id=?1 AND n.note_id=t.note_id
            JOIN elf_notes f ON f.node_id=?1 AND f.input_id=n.input_id AND f.kind='NT_FILE'
            JOIN elf_file_mappings m ON m.node_id=?1 AND m.note_id=f.note_id AND m.start_va<=t.addr AND t.addr<m.end_va
            ORDER BY t.note_id, t.reg, m.note_id, m.ordinal",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let nid: i64 = r.get(0)?;
            links.entry(nid).or_default().files.push(json!({
                "register_name": r.get::<_, String>(1)?,
                "mapping_note_id": r.get::<_, i64>(2)?,
                "mapping_ordinal": r.get::<_, i64>(3)?,
            }));
        }
    }
    {
        let mut s = v12.prepare(
            "SELECT t.note_id, r.unit_id, r.ordinal
             FROM elf_threads t
             JOIN elf_notes n ON n.node_id=t.node_id AND n.note_id=t.note_id
             JOIN inputs i ON i.node_id=t.node_id AND i.input_id=n.input_id
             JOIN code_units u ON u.node_id=t.node_id AND u.input_id=i.input_id AND u.target_id=i.target_id
             JOIN code_ranges r ON r.node_id=t.node_id AND r.unit_id=u.unit_id AND r.address_space='virtual'
             WHERE t.node_id=?1 AND r.start_addr<=t.instruction_va AND t.instruction_va<r.end_addr
             ORDER BY t.note_id, u.unit_id, r.ordinal",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let nid: i64 = r.get(0)?;
            links.entry(nid).or_default().code.push(json!({
                "unit_id": r.get::<_, String>(1)?,
                "range_ordinal": r.get::<_, i64>(2)?,
            }));
        }
    }
    {
        let mut s = v12.prepare(
            "SELECT t.note_id, g.id
             FROM elf_threads t
             JOIN elf_notes n ON n.node_id=t.node_id AND n.note_id=t.note_id
             JOIN inputs i ON i.node_id=t.node_id AND i.input_id=n.input_id
             JOIN goroutines g ON g.node_id=t.node_id AND g.target_id=i.target_id
             WHERE t.node_id=?1
               AND substr(lower(g.stack_lo),1,2)='0x' AND substr(lower(g.stack_hi),1,2)='0x'
               AND length(g.stack_lo) BETWEEN 3 AND 18 AND length(g.stack_hi) BETWEEN 3 AND 18
               AND substr(lower(g.stack_lo),3) NOT GLOB '*[^0123456789abcdef]*'
               AND substr(lower(g.stack_hi),3) NOT GLOB '*[^0123456789abcdef]*'
               AND substr('0000000000000000'||substr(upper(g.stack_lo),3),-16)<=hex(t.stack_va)
               AND hex(t.stack_va)<substr('0000000000000000'||substr(upper(g.stack_hi),3),-16)
             ORDER BY t.note_id, g.id",
        )?;
        let mut rows = s.query([node_id])?;
        while let Some(r) = rows.next()? {
            let nid: i64 = r.get(0)?;
            links
                .entry(nid)
                .or_default()
                .go_stacks
                .push(r.get::<_, i64>(1)?);
        }
    }
    let mut upd =
        v12.prepare_cached("UPDATE elf_threads SET links_json=?1 WHERE node_id=?2 AND note_id=?3")?;
    for (nid, item) in links {
        upd.execute(params![
            serde_json::to_string(&json!({
                "files": item.files,
                "code": item.code,
                "go_stacks": item.go_stacks,
            }))?,
            node_id,
            nid,
        ])?;
    }
    Ok(())
}

/// Atomically seal completed single-node staging tables + direct v12 inventories into `analysis.db`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_staging_into_v12(
    v12: &mut Connection,
    staging_path: &Path,
    node_id: &str,
    capture_id: &str,
    p: &WriteParams<'_>,
    summary: &SingleNodeWriteSummary,
    attribution_basis: &HashMap<String, &'static str>,
    candidates: &[ProcessAttributionCandidate],
    lime_started: Option<&str>,
    lime_ended: Option<&str>,
) -> Result<()> {
    v12.execute(
        "ATTACH DATABASE ? AS stg",
        [staging_path.to_string_lossy().as_ref()],
    )?;
    let res = (|| -> Result<()> {
        let tx = v12.transaction()?;

        // Update node timestamps & run metadata from staging in-place.
        let lime_s_ns = parse_timestamp_ns(lime_started);
        let lime_e_ns = parse_timestamp_ns(lime_ended);
        tx.execute(
            "UPDATE capture_nodes
             SET (node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc,
                  capture_started_ns, capture_ended_ns, capture_policy, atomic, poddump_count, sub_output_dir, policy_summary_json) =
                 (SELECT node_name, boot_id, kernel_release, capture_started_utc, capture_finished_utc,
                         ?2, ?3, capture_policy, atomic, poddump_count, sub_output_dir, policy_summary_json
                  FROM stg.capture_nodes LIMIT 1)
             WHERE node_id = ?1",
            params![node_id, lime_s_ns, lime_e_ns],
        )?;

        // Pack engine_runs & artifacts JSON cleanly into analysis_runs.
        let engine_runs_json = serde_json::to_string(
            &tx.prepare("SELECT engine_name,run_id,status,started_at,ended_at,error_count,warning_count,detail_manifest_json FROM stg.engine_runs ORDER BY engine_name")?
                .query_map([], |r| {
                    Ok(json!({
                        "engine_name": r.get::<_, String>(0)?,
                        "run_id": r.get::<_, String>(1)?,
                        "status": r.get::<_, String>(2)?,
                        "started_at": r.get::<_, String>(3)?,
                        "ended_at": r.get::<_, Option<String>>(4)?,
                        "error_count": r.get::<_, i64>(5)?,
                        "warning_count": r.get::<_, i64>(6)?,
                        "detail_manifest_json": r.get::<_, Option<String>>(7)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )?;
        let artifacts_json = serde_json::to_string(
            &tx.prepare("SELECT path,kind,sha256,size_bytes FROM stg.artifacts ORDER BY path")?
                .query_map([], |r| {
                    Ok(json!({
                        "path": r.get::<_, String>(0)?,
                        "kind": r.get::<_, String>(1)?,
                        "sha256": r.get::<_, String>(2)?,
                        "size_bytes": r.get::<_, i64>(3)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )?;
        let cri_index: Option<String> = tx
            .query_row(
                "SELECT value FROM stg.storage_state WHERE key='cri_index'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        tx.execute(
            "UPDATE analysis_runs
             SET ended_at=?1, overall_status=?2, cri_index_json=?3, engine_runs_json=?4, artifacts_json=?5,
                 capture_id=?6, post_analysis_hash_verified=?7
             WHERE run_id=?8",
            params![
                p.finished_at,
                summary.overall_status,
                cri_index,
                engine_runs_json,
                artifacts_json,
                capture_id,
                if summary.post_analysis_hash_verified { 1i64 } else { 0i64 },
                p.run_id,
            ],
        )?;

        // Copy non-memory inputs (manifests, ISF, etc.) not already streamed into `inputs`.
        {
            let mut stmt = tx.prepare(
                "SELECT input_id, run_id, input_kind, file_path, sha256, size_bytes, captured_started_at, captured_ended_at, capture_status FROM stg.inputs",
            )?;
            let mut rows = stmt.query([])?;
            let mut ins = tx.prepare_cached(
                "INSERT OR IGNORE INTO inputs(
                    node_id,input_id,run_id,input_kind,file_path,sha256,size_bytes,
                    captured_started_at,captured_ended_at,capture_started_ns,capture_ended_ns,
                    clock_domain,capture_status
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'wall_realtime_ns',?12)",
            )?;
            while let Some(r) = rows.next()? {
                let s_at: Option<String> = r.get(6)?;
                let e_at: Option<String> = r.get(7)?;
                ins.execute(params![
                    node_id,
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    s_at,
                    e_at,
                    parse_timestamp_ns(s_at.as_deref()),
                    parse_timestamp_ns(e_at.as_deref()),
                    r.get::<_, String>(8)?,
                ])?;
            }
        }

        // Copy diagnostics & capabilities into unified `diagnostics` without colliding with stream diagnostics.
        let diag_base: i64 = tx.query_row(
            "SELECT coalesce(max(id),0) FROM diagnostics WHERE node_id=?1",
            [node_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO diagnostics(node_id, id, entry_kind, engine_name, severity, code, target_id, address, message, detail_json)
             SELECT ?1, ?2 + rowid, 'diagnostic', engine_name, severity, code, target_id, address, message, detail_json FROM stg.diagnostics",
            params![node_id, diag_base],
        )?;
        let cap_base: i64 = tx.query_row(
            "SELECT coalesce(max(id),0) FROM diagnostics WHERE node_id=?1",
            [node_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO diagnostics(node_id, id, entry_kind, engine_name, severity, code, target_id, message, detail_json)
             SELECT ?1, ?2 + rowid, 'capability', engine, status, feature, target_id, record_id, completeness FROM stg.capabilities",
            params![node_id, cap_base],
        )?;

        // Copy `record_refs` & `blob_refs`.
        tx.execute(
            "INSERT OR IGNORE INTO record_refs(node_id,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,sha256,source_file,source_pointer,schema_version)
             SELECT ?1,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,sha256,source_file,source_pointer,12 FROM stg.record_refs",
            [node_id],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO record_refs(node_id,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,source_file_offset,address_space,address_be,sha256,schema_version)
             SELECT ?1,'blob:'||blob_id,'blob_ref',engine,NULL,input_id,path,byte_offset,byte_length,source_file_offset,address_space,address,sha256,12 FROM stg.blob_refs",
            [node_id],
        )?;

        // Copy `kernel_field_reads` & `kernel_field_spans`.
        tx.execute(
            "INSERT OR REPLACE INTO kernel_field_reads
             SELECT ?1,owner_type,owner_address,member,status,field_address,bit_offset,bit_width,value_kind,value_text,inline_bytes,target_type,target_address,detail
             FROM stg.kernel_field_reads",
            [node_id],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO kernel_field_spans
             SELECT ?1,owner_type,owner_address,member,relative_offset,physical_address,source_offset,byte_length
             FROM stg.kernel_field_spans",
            [node_id],
        )?;

        // Copy `processes` enriched with `sections_json` & `attribution_basis`.
        let mut sections_by_proc: HashMap<String, Vec<Value>> = HashMap::new();
        {
            let mut s = tx.prepare("SELECT process_key,section,engine,record_id,status FROM stg.process_sections ORDER BY process_key,section,engine")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(0)?;
                sections_by_proc.entry(pk).or_default().push(json!({
                    "section": r.get::<_, String>(1)?,
                    "engine": r.get::<_, String>(2)?,
                    "record_id": r.get::<_, String>(3)?,
                    "status": r.get::<_, String>(4)?,
                }));
            }
        }
        {
            let mut s = tx.prepare(
                "SELECT process_key,target_id,task_address,host_pid,host_tgid,ppid,comm,starttime_ticks,
                        pod_name,pod_namespace,pod_uid,container_id,container_name,cgroup_path,core_input_id,
                        match_status,runtime_family,runtime_version,runtime_kind,detail_file,json_pointer
                 FROM stg.processes",
            )?;
            let mut rows = s.query([])?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO processes(
                    node_id,process_key,target_id,task_address,host_pid,host_tgid,ppid,comm,starttime_ticks,
                    pod_name,pod_namespace,pod_uid,container_id,container_name,cgroup_path,core_input_id,
                    match_status,attribution_basis,runtime_family,runtime_version,runtime_kind,sections_json,
                    detail_file,json_pointer,node_name
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)",
            )?;
            let node_name = p.kernel_report.kernel.case.source_node_name();
            while let Some(r) = rows.next()? {
                let pk: String = r.get(0)?;
                let mstatus: String = r.get(15)?;
                let basis = attribution_basis
                    .get(&pk)
                    .copied()
                    .unwrap_or(match mstatus.as_str() {
                        "matched" => "verified_ticks",
                        "core_only" => "core_only",
                        "kernel_only" => "kernel_only",
                        "ambiguous" => "ambiguous_candidates",
                        other => other,
                    });
                let sec_json = sections_by_proc
                    .remove(&pk)
                    .map(|v| serde_json::to_string(&v))
                    .transpose()?
                    .unwrap_or_else(|| "[]".to_string());
                ins.execute(params![
                    node_id,
                    pk,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                    r.get::<_, Option<String>>(12)?,
                    r.get::<_, Option<String>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                    mstatus,
                    basis,
                    r.get::<_, Option<String>>(16)?,
                    r.get::<_, Option<String>>(17)?,
                    r.get::<_, Option<String>>(18)?,
                    sec_json,
                    r.get::<_, String>(19)?,
                    r.get::<_, String>(20)?,
                    node_name,
                ])?;
            }
        }
        {
            let mut ins_c = tx.prepare_cached(
                "INSERT OR REPLACE INTO process_attribution_candidates(
                    node_id,target_id,candidate_key,host_pid,core_starttime_ticks,kernel_process_key,
                    kernel_starttime_ticks,task_address,candidate_status,basis
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            )?;
            for c in candidates {
                ins_c.execute(params![
                    node_id,
                    c.target_id,
                    c.candidate_key,
                    c.host_pid,
                    c.core_starttime_ticks,
                    c.kernel_process_key,
                    c.kernel_starttime_ticks,
                    c.task_address,
                    c.candidate_status,
                    c.basis,
                ])?;
            }
        }

        // Merge `kernel_threads` + `kernel_thread_activities` + `kernel_syscall_buffers`.
        struct ThreadActivityRow {
            syscall_name: Option<String>,
            syscall_status: Option<String>,
            saved_rip: Option<String>,
            saved_rsp: Option<String>,
            vma_path: Option<String>,
            is_anonymous_exec: Option<i64>,
            exe_path: Option<String>,
            exe_unlinked: Option<i64>,
            backing_status: Option<String>,
            target_fd: Option<i64>,
            target_file_address: Option<String>,
        }
        let mut acts_by_proc_tid: HashMap<(String, i64), ThreadActivityRow> = HashMap::new();
        {
            let mut s = tx.prepare(
                "SELECT process_key,tid,syscall_name,syscall_status,saved_rip,saved_rsp,vma_path,is_anonymous_exec,exe_path,exe_unlinked,backing_status,target_fd,target_file_address
                 FROM stg.kernel_thread_activities",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                acts_by_proc_tid.insert(
                    (r.get(0)?, r.get(1)?),
                    ThreadActivityRow {
                        syscall_name: r.get(2)?,
                        syscall_status: r.get(3)?,
                        saved_rip: r.get(4)?,
                        saved_rsp: r.get(5)?,
                        vma_path: r.get(6)?,
                        is_anonymous_exec: r.get(7)?,
                        exe_path: r.get(8)?,
                        exe_unlinked: r.get(9)?,
                        backing_status: r.get(10)?,
                        target_fd: r.get(11)?,
                        target_file_address: r.get(12)?,
                    },
                );
            }
        }
        let mut bufs_by_proc_tid: HashMap<(String, i64), Vec<Value>> = HashMap::new();
        {
            let mut s = tx.prepare(
                "SELECT process_key,tid,fd,current_file_address,argument,role,buffer_va,requested_bytes,recovered_bytes,source,preview_utf8,preview_hex,detail_file,json_pointer
                 FROM stg.kernel_syscall_buffers ORDER BY id",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                bufs_by_proc_tid
                    .entry((r.get(0)?, r.get(1)?))
                    .or_default()
                    .push(json!({
                        "fd": r.get::<_, Option<i64>>(2)?,
                        "current_file_address": r.get::<_, Option<String>>(3)?,
                        "argument": r.get::<_, Option<String>>(4)?,
                        "role": r.get::<_, Option<String>>(5)?,
                        "buffer_va": r.get::<_, Option<String>>(6)?,
                        "requested_bytes": r.get::<_, Option<i64>>(7)?,
                        "recovered_bytes": r.get::<_, Option<i64>>(8)?,
                        "source": r.get::<_, Option<String>>(9)?,
                        "preview_utf8": r.get::<_, Option<String>>(10)?,
                        "preview_hex": r.get::<_, Option<String>>(11)?,
                        "detail_file": r.get::<_, String>(12)?,
                        "json_pointer": r.get::<_, String>(13)?,
                    }));
            }
        }
        {
            let mut s = tx.prepare("SELECT id,process_key,tid,task_address,comm,rip,rsp,rbp,source,detail_file,json_pointer FROM stg.kernel_threads")?;
            let mut rows = s.query([])?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO kernel_threads(
                    node_id,id,process_key,tid,task_address,comm,rip,rsp,rbp,
                    syscall_name,syscall_status,vma_path,vma_perms,is_anonymous_exec,exe_path,exe_unlinked,backing_status,
                    target_fd,target_file_address,syscall_buffers_json,source,detail_file,json_pointer
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
            )?;
            while let Some(r) = rows.next()? {
                let pk: String = r.get(1)?;
                let tid: i64 = r.get(2)?;
                let act = acts_by_proc_tid.remove(&(pk.clone(), tid));
                let bufs = bufs_by_proc_tid
                    .remove(&(pk.clone(), tid))
                    .map(|v| serde_json::to_string(&v))
                    .transpose()?
                    .unwrap_or_else(|| "[]".to_string());
                ins.execute(params![
                    node_id,
                    r.get::<_, i64>(0)?,
                    pk,
                    tid,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?
                        .or_else(|| act.as_ref().and_then(|a| a.saved_rip.clone())),
                    r.get::<_, Option<String>>(6)?
                        .or_else(|| act.as_ref().and_then(|a| a.saved_rsp.clone())),
                    r.get::<_, Option<String>>(7)?,
                    act.as_ref().and_then(|a| a.syscall_name.clone()),
                    act.as_ref().and_then(|a| a.syscall_status.clone()),
                    act.as_ref().and_then(|a| a.vma_path.clone()),
                    act.as_ref().and_then(|a| a.is_anonymous_exec),
                    act.as_ref().and_then(|a| a.exe_path.clone()),
                    act.as_ref().and_then(|a| a.exe_unlinked),
                    act.as_ref().and_then(|a| a.backing_status.clone()),
                    act.as_ref().and_then(|a| a.target_fd),
                    act.as_ref().and_then(|a| a.target_file_address.clone()),
                    bufs,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                ])?;
            }
        }

        // Copy `kernel_vmas` + attach code anomaly fields.
        tx.execute(
            "INSERT INTO kernel_vmas(node_id,id,process_key,host_pid,start_va,end_va,flags,perms,file_path,inode_address,unlinked,is_anon_exec,file_path_basis,file_path_error)
             SELECT ?1,id,process_key,host_pid,start_va,end_va,flags,perms,file_path,inode_address,unlinked,is_anon_exec,file_path_basis,file_path_error FROM stg.kernel_vmas",
            [node_id],
        )?;
        tx.execute(
            "UPDATE kernel_vmas
             SET anomaly_kind=(SELECT a.kind FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1),
                 pod_uid=(SELECT a.pod_uid FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1),
                 comm=(SELECT a.comm FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1),
                 modified_pages=coalesce((SELECT a.modified_pages FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1),0),
                 anomaly_preview_hex=(SELECT a.preview_hex FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1),
                 anomaly_detail_json=(SELECT a.detail_json FROM stg.kernel_code_anomalies a WHERE a.process_key=kernel_vmas.process_key AND a.vma_start=kernel_vmas.start_va AND a.vma_end=kernel_vmas.end_va LIMIT 1)
             WHERE node_id=?1",
            [node_id],
        )?;

        // Copy `kernel_fds` enriched with canonical `resource_id`/`resource_kind`.
        tx.execute(
            "INSERT INTO kernel_fds(
                node_id,id,process_key,observed_process_key,host_pid,fd,file_address,kind,path,inode_address,inode_number,
                sk_address,filesystem_magic,unlinked,superblock_address,mapping_address,resource_id,resource_kind,
                detail_file,json_pointer,binding_pointer
             )
             SELECT ?1,k.id,k.process_key,k.observed_process_key,k.host_pid,k.fd,k.file_address,k.kind,k.path,k.inode_address,k.inode_number,
                    k.sk_address,k.filesystem_magic,k.unlinked,k.superblock_address,k.mapping_address,
                    CASE WHEN k.sk_address IS NOT NULL THEN 'res:sock:'||k.sk_address
                         WHEN k.inode_address IS NOT NULL THEN 'res:inode:'||k.inode_address
                         ELSE 'res:file:'||k.file_address END,
                    CASE WHEN k.sk_address IS NOT NULL THEN 'socket' ELSE k.kind END,
                    k.detail_file,k.json_pointer,k.binding_pointer
             FROM stg.kernel_fds k",
            [node_id],
        )?;

        // Copy `kernel_files` (dcache + vfs_residual) and LZ4 cached file extents directly into v12.
        tx.execute(
            "INSERT INTO kernel_files(node_id,file_id,origin_kind,path,inode_address,inode_number,size_bytes,cached_pages,cached_bytes,status,record_id,detail_file,line_number,byte_offset,byte_length)
             SELECT ?1,f.file_id,'dcache',f.path,f.inode_address,f.inode_number,f.size_bytes,f.cached_pages,f.cached_bytes,f.status,
                    (SELECT r.record_id FROM stg.file_records r WHERE r.file_id=f.file_id),
                    f.detail_file,f.line_number,f.byte_offset,f.byte_length
             FROM stg.kernel_files_dcache f",
            [node_id],
        )?;
        for (idx, f) in p.kernel_report.dcache_files.iter().enumerate() {
            let fid = if f.file_id.is_empty() {
                (idx + 1).to_string()
            } else {
                f.file_id.clone()
            };
            result_store::save_extents_v12(
                &tx,
                node_id,
                &p.kernel_report.kernel.case,
                &fid,
                &f.extents,
            )?;
        }
        tx.execute(
            "INSERT INTO kernel_files(node_id,file_id,origin_kind,path,inode_address,inode_number,fs_kind,nlink,unlinked,is_elf,size_bytes,cached_pages,preview)
             SELECT ?1,'vfs:'||inode_address,'vfs_residual',path,inode_address,inode_number,fs_kind,nlink,unlinked,is_elf,size_bytes,cached_pages,preview
             FROM stg.vfs_residual_files",
            [node_id],
        )?;

        // Copy `kernel_socket_entries` (live merged with socket_states + timewait).
        tx.execute(
            "INSERT INTO kernel_socket_entries(
                node_id,id,socket_lifecycle,sock_address,file_address,inode_number,netns_inum,family,protocol,state,
                src_ip,src_port,dst_ip,dst_port,unix_path,owner_pids_json,
                receive_unread_bytes,send_not_sent_bytes,send_unacknowledged_bytes,peer_receive_window_bytes,
                queued_bytes,copied_seq,rcv_nxt,write_seq,snd_nxt,snd_una,snd_wnd,packets_out,
                payload_recovered_bytes,payload_status,payload_preview_utf8,payload_preview_hex,detail_file,json_pointer
             )
             SELECT ?1,s.id,'live',s.sock_address,s.file_address,s.inode_number,s.netns_inum,s.family,s.protocol,s.state,
                    s.src_ip,s.src_port,s.dst_ip,s.dst_port,s.unix_path,s.owner_pids_json,
                    st.receive_unread_bytes,st.send_not_sent_bytes,st.send_unacknowledged_bytes,st.peer_receive_window_bytes,
                    st.queued_bytes,st.copied_seq,st.rcv_nxt,st.write_seq,st.snd_nxt,st.snd_una,st.snd_wnd,st.packets_out,
                    st.payload_recovered_bytes,st.payload_status,st.payload_preview_utf8,st.payload_preview_hex,s.detail_file,s.json_pointer
             FROM stg.kernel_sockets s
             LEFT JOIN stg.kernel_socket_states st ON st.sock_address = s.sock_address",
            [node_id],
        )?;
        let sock_max: i64 = tx.query_row(
            "SELECT coalesce(max(id),0) FROM kernel_socket_entries WHERE node_id=?1",
            [node_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO kernel_socket_entries(
                node_id,id,socket_lifecycle,sock_address,netns_address,netns_inum,family,state,
                src_ip,src_port,dst_ip,dst_port,tw_substate,rcv_nxt,snd_nxt,detail_file,json_pointer
             )
             SELECT ?1,?2+id,'timewait',sk_address,netns_address,netns_inum,family,state,
                    src_ip,src_port,dst_ip,dst_port,tw_substate,tw_rcv_nxt,tw_snd_nxt,detail_file,json_pointer
             FROM stg.kernel_timewait_sockets",
            params![node_id, sock_max],
        )?;

        // Copy net tables, slab records, kernel events.
        tx.execute(
            "INSERT INTO kernel_net_tables(
                node_id,entry_kind,id,address,sock_address,file_address,netns_address,zone,status_bits,protocol,
                src_ip,src_port,dst_ip,dst_port,reply_src_ip,reply_src_port,reply_dst_ip,reply_dst_port,
                owner_pids_json,peer_sk_addresses_json,detail_file,json_pointer
             )
             SELECT ?1,'conntrack',id,ct_address,sock_address,file_address,netns_address,zone,status_bits,protocol,
                    orig_src_ip,orig_src_port,orig_dst_ip,orig_dst_port,reply_src_ip,reply_src_port,reply_dst_ip,reply_dst_port,
                    owner_pids_json,peer_sk_addresses_json,detail_file,json_pointer
             FROM stg.kernel_conntrack",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO kernel_net_tables(
                node_id,entry_kind,id,address,src_ip,mac_address,nud_state,interface_name,net_device_address,detail_file,json_pointer
             )
             SELECT ?1,'arp',id,neighbour_address,ip_address,mac_address,nud_state,interface,net_device_address,detail_file,json_pointer
             FROM stg.kernel_arp_neighbors",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO slab_records(
                node_id,slab_kind,object_address,host_pid,host_tgid,comm,state,exit_code,start_boottime_ns,
                parent_comm,pod_uid,pod_name,container_id,cgroup_path,spoofed_kthread,fields_or_owners_json
             )
             SELECT ?1,'dead_task',task_address,host_pid,host_tgid,comm,state,exit_code,start_boottime_ns,
                    parent_comm,pod_uid,pod_name,container_id,cgroup_path,spoofed_kthread,fields_json
             FROM stg.slab_dead_tasks",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO slab_records(node_id,slab_kind,object_address,nodename,netns_inum,mntns_inum,status,fields_or_owners_json)
             SELECT ?1,'nsproxy',nsproxy_address,nodename,netns_inum,mntns_inum,status,live_owners_json FROM stg.slab_namespaces",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO kernel_events(node_id,event_kind,id,ts_or_seq,level,facility,caller_or_source,message_or_preview,detail_json,detail_file,json_pointer)
             SELECT ?1,'printk',id,seq,level,facility,caller,message,json_object('ts_nsec',ts_nsec),detail_file,json_pointer FROM stg.printk_events",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO kernel_events(node_id,event_kind,id,caller_or_source,address_or_path,pod_uid,host_pid,message_or_preview,detail_json)
             SELECT ?1,'tty',id,source,tty_address,pod_uid,pgrp_pid,read_buf_utf8,
                    json_object('tty_name',tty_name,'driver_name',driver_name,'index_num',index_num,'session_pid',session_pid,
                                'owner_pids_json',owner_pids_json,'echo_buf_utf8',echo_buf_utf8,'flip_active_utf8',flip_active_utf8,
                                'flip_free_residual_utf8',flip_free_residual_utf8,'recovered_bytes',recovered_bytes)
             FROM stg.kernel_tty_buffers",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO kernel_events(node_id,event_kind,id,caller_or_source,address_or_path,pod_uid,pod_name,pod_namespace,container_id,host_pid,message_or_preview,detail_json)
             SELECT ?1,'carved',id,kind||':'||source,address_or_path,pod_uid,pod_name,pod_namespace,container_id,host_pid,text_preview,detail_json
             FROM stg.carved_artifacts",
            [node_id],
        )?;

        // Runtime code, ranges, goroutines, objects, roots, artifacts.
        let mut reps_by_unit: HashMap<String, Vec<Value>> = HashMap::new();
        {
            let mut s = tx.prepare("SELECT unit_id,representation_id,kind,producer,producer_version,status,record_id FROM stg.code_representations ORDER BY unit_id,kind,representation_id")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                reps_by_unit
                    .entry(r.get::<_, String>(0)?)
                    .or_default()
                    .push(json!({
                        "representation_id": r.get::<_, String>(1)?,
                        "kind": r.get::<_, String>(2)?,
                        "producer": r.get::<_, String>(3)?,
                        "producer_version": r.get::<_, String>(4)?,
                        "status": r.get::<_, String>(5)?,
                        "record_id": r.get::<_, String>(6)?,
                    }));
            }
        }
        {
            let mut s = tx.prepare(
                "SELECT u.unit_id,u.engine,u.target_id,u.input_id,u.module_id,u.name,u.kind,u.record_id,u.source_file,u.source_line,u.dialect,f.flow_json
                 FROM stg.code_units u LEFT JOIN stg.function_flow_views f USING(unit_id)",
            )?;
            let mut rows = s.query([])?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO code_units(node_id,unit_id,engine,target_id,input_id,module_id,name,kind,record_id,source_file,source_line,dialect,representations_json,flow_json)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            )?;
            while let Some(r) = rows.next()? {
                let uid: String = r.get(0)?;
                let rjson = reps_by_unit
                    .remove(&uid)
                    .map(|v| serde_json::to_string(&v))
                    .transpose()?
                    .unwrap_or_else(|| "[]".into());
                ins.execute(params![
                    node_id,
                    uid,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<i64>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    rjson,
                    r.get::<_, Option<String>>(11)?,
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO code_ranges SELECT ?1,unit_id,ordinal,address_space,start_addr,end_addr FROM stg.code_ranges",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO goroutines SELECT ?1,id,target_id,goid,g_address,atomicstatus,status_label,waitreason,top_func_name,top_pc,stack_lo,stack_hi,frame_count,detail_file,json_pointer FROM stg.goroutines",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO runtime_objects SELECT ?1,object_id,engine,target_id,input_id,address,type_name,object_kind,status,record_id FROM stg.runtime_objects",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO runtime_roots SELECT ?1,root_id,engine,target_id,input_id,kind,goroutine_address,frame_index,slot_address,value_address,func_name,raw_pc,argp,frame_identity,status,record_id,root_kind,symbol_name,section_name,target_object_id,type_name,detail_json FROM stg.runtime_roots",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO runtime_artifacts(node_id,item_kind,item_id,engine,target_id,input_id,sub_kind,source_object_id,status,value_summary,complete,fd_number,laddr,raddr,path,url,method,record_id)
             SELECT ?1,'artifact',artifact_id,engine,target_id,input_id,artifact_kind,source_object_id,status,value_summary,complete,fd_number,laddr,raddr,path,url,method,record_id FROM stg.runtime_artifacts",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO runtime_artifacts(node_id,item_kind,item_id,engine,target_id,input_id,sub_kind,source_object_id,status,complete,fd_number,laddr,raddr,path,record_id)
             SELECT ?1,'handle',handle_id,engine,target_id,input_id,handle_kind,object_id,status,complete,fd_number,laddr,raddr,path,record_id FROM stg.runtime_handles",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO runtime_artifacts(node_id,item_kind,item_id,engine,target_id,sub_kind,section,status,record_id)
             SELECT ?1,'target_obs',target_id||':'||section||':'||engine||':'||record_id,engine,target_id,section,section,status,record_id FROM stg.target_observations",
            [node_id],
        )?;

        // Cross-layer bridges (`memory_resource_files` with Core-vs-LiME capture skew + `memory_resource_bindings` + `evidence_links`).
        {
            let mut s = tx.prepare(
                "SELECT f.fd_row_id, f.input_id, f.fd_number, f.file_key, f.resource_id, f.status, f.target_type, f.target_address, f.f_op_symbol,
                        c.captured_started_at, c.captured_ended_at
                 FROM stg.memory_resource_files f
                 LEFT JOIN stg.inputs c ON c.input_id = f.input_id",
            )?;
            let mut rows = s.query([])?;
            let mut ins = tx.prepare_cached(
                "INSERT INTO memory_resource_files(
                    node_id,fd_row_id,input_id,fd_number,file_key,resource_id,status,target_type,target_address,f_op_symbol,
                    core_started_ns,core_ended_ns,lime_started_ns,lime_ended_ns,capture_time_relation,capture_skew_ns
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            )?;
            while let Some(r) = rows.next()? {
                let cs = parse_timestamp_ns(r.get::<_, Option<String>>(9)?.as_deref());
                let ce = parse_timestamp_ns(r.get::<_, Option<String>>(10)?.as_deref());
                let (rel, skew) = capture_time_skew(cs, ce, lime_s_ns, lime_e_ns);
                ins.execute(params![
                    node_id,
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    cs,
                    ce,
                    lime_s_ns,
                    lime_e_ns,
                    rel,
                    skew,
                ])?;
            }
        }
        tx.execute(
            "INSERT INTO memory_resource_bindings(
                node_id,binding_id,verified_fd_row_id,engine,target_id,process_key,resource_id,fd_number,
                binding_kind,status,confidence,reason,artifact_id,object_id,record_id
             )
             SELECT ?1,b.binding_id,
                    (SELECT o.fd_row_id FROM stg.memory_resource_objects o WHERE o.binding_id=b.binding_id LIMIT 1),
                    b.engine,b.target_id,b.process_key,b.resource_id,b.fd_number,
                    b.binding_kind,b.status,b.confidence,b.reason,b.artifact_id,b.object_id,b.record_id
             FROM stg.runtime_resource_bindings b",
            [node_id],
        )?;
        tx.execute(
            "INSERT INTO evidence_links SELECT ?1,link_id,engine,source_id,target_id,relationship,status,record_id,member_name,element_index FROM stg.evidence_links",
            [node_id],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO evidence_links(node_id,link_id,engine,source_id,target_id,relationship,status,record_id,member_name,element_index)
             SELECT ?1,'rowner:'||resource_id||':'||process_key||':'||fd||':'||observation_pointer,'kernel',process_key,resource_id,'resource_owner','observed',observation_pointer,binding_pointer,fd
             FROM stg.resource_owners",
            [node_id],
        )?;

        // Pod inventory + Control plane + Isolation + Secrets + Sessions + Drift + Horizontal + Chains + Timeline + Indicators.
        copy_operational_tables(&tx, "stg", node_id)?;

        // Collect binary kernel structures, ELF thread execution links, socket multi-owners, and packet filters directly into v12.
        collect_v12_structures(&tx, node_id, p.kernel_report)?;
        link_v12_elf_execution(&tx, node_id)?;
        populate_v12_socket_owners_and_filters(&tx, node_id, p.kernel_report)?;

        // Seal publication state and assert 0 FK violations inside this atomic transaction.
        tx.execute(
            "UPDATE analysis_runs SET view_state='complete', dashboard_view_state='complete', catalog_complete=1 WHERE run_id=?1",
            [p.run_id],
        )?;
        let fk_err: i64 =
            tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })?;
        ensure!(
            fk_err == 0,
            "Schema v12 single-node seal detected {fk_err} foreign key violations"
        );
        tx.commit()?;
        Ok(())
    })();

    v12.execute_batch("DETACH DATABASE stg")?;
    res?;
    v12.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")?;
    Ok(())
}

pub(crate) fn copy_operational_tables(
    tx: &Connection,
    schema_prefix: &str,
    scope_key: &str,
) -> Result<()> {
    tx.execute(&format!(
        "INSERT INTO pod_inventory(
            scope_key,node_name,pod_uid,pod_name,pod_namespace,pod_ip,state,sandbox_status,pause_pid,
            netns_inum,mntns_inum,live_proc_count,dead_slab_count,target_dump_count,death_cause,confidence,basis_json,
            workload_stem,anomaly_score,diff_profile_json,dossier_json
         )
         SELECT ?1,i.node_name,i.pod_uid,i.pod_name,i.pod_namespace,i.pod_ip,i.state,i.sandbox_status,i.pause_pid,
                i.netns_inum,i.mntns_inum,i.live_proc_count,i.dead_slab_count,i.target_dump_count,i.death_cause,i.confidence,i.basis_json,
                p.workload_stem,coalesce(p.anomaly_score,0),p.profile_json,d.dossier_json
         FROM {schema_prefix}.pod_inventory i
         LEFT JOIN {schema_prefix}.pod_diff_profiles p ON p.node_name=i.node_name AND p.pod_uid=i.pod_uid
         LEFT JOIN {schema_prefix}.pod_dossiers d ON d.node_name=i.node_name AND d.pod_uid=i.pod_uid"
    ), [scope_key])?;

    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,connection_id,detail_file,byte_offset,byte_length)
         SELECT ?1,'cs_connection',id,node_name,connection_id,detail_file,byte_offset,byte_length FROM {schema_prefix}.control_socket_connections"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,connection_id,sub_key,pod_uid,pod_name,pod_namespace,score_or_pid,payload_json)
         SELECT ?1,'cs_owner',connection_id||'|'||socket||'|'||process_key,connection_id,socket,pod_uid,pod_name,pod_namespace,host_pid,process_key FROM {schema_prefix}.control_socket_owners"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,connection_id,detail_file,byte_offset,byte_length)
         SELECT ?1,'cs_evidence',id,node_name,connection_id,detail_file,byte_offset,byte_length FROM {schema_prefix}.control_socket_evidence"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,connection_id,detail_file,byte_offset,byte_length)
         SELECT ?1,'cs_call',id,node_name,connection_id,detail_file,byte_offset,byte_length FROM {schema_prefix}.control_socket_calls"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,sub_key,status,detail_file,payload_json)
         SELECT ?1,'cri_obs',observation_id,method||'|'||message_type,decode_status||'|'||mapping_status,detail_file,json_object('record_id',record_id,'json_pointer',json_pointer) FROM {schema_prefix}.cri_observations"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,connection_id,pod_uid,status)
         SELECT ?1,'cri_pod_link',observation_id||'|'||pod_uid,observation_id,pod_uid,status FROM {schema_prefix}.cri_pod_links"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,connection_id,pod_uid,pod_name,pod_namespace)
         SELECT ?1,'cri_pod_meta',observation_id||'|'||pod_uid,observation_id,pod_uid,pod_name,pod_namespace FROM {schema_prefix}.cri_pod_metadata"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,sub_key,node_name,capture_id,boot_id,payload_json)
         SELECT ?1,'api_usage',id,kind,node_name,capture_id,boot_id,payload FROM {schema_prefix}.api_usage_records"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,pod_uid,sub_key,target_uid,payload_json)
         SELECT ?1,'pod_comparison',baseline_node||'|'||baseline_pod_uid||'|'||target_node||'|'||target_pod_uid,baseline_node,baseline_pod_uid,target_node,target_pod_uid,comparison_json FROM {schema_prefix}.pod_comparisons"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,pod_namespace,sub_key,capture_id,payload_json)
         SELECT ?1,'sa_chain',CAST(chain_index AS TEXT),node_name,account_namespace,service_account,capture_id,record_json FROM {schema_prefix}.service_account_chains"
    ), [scope_key])?;
    tx.execute(&format!(
        "INSERT INTO control_plane_records(scope_key,record_kind,record_id,node_name,pod_uid,pod_name,payload_json)
         SELECT ?1,'image_flow',CAST(flow_index AS TEXT),node_name,pod_uid,pod_name,record_json FROM {schema_prefix}.workload_image_flows"
    ), [scope_key])?;

    for (kind, tbl) in [
        ("scope", "isolation_scopes"),
        ("task", "isolation_tasks"),
        ("mount", "isolation_mounts"),
        ("host_access", "host_accesses"),
    ] {
        tx.execute(&format!(
            "INSERT INTO isolation_records SELECT ?1,?2,id,scope_id,node_name,capture_id,boot_id,task_id,process_key,host_tid,host_tgid,pod_uid,pod_name,pod_namespace,container_id,detail_file,byte_offset,byte_length FROM {schema_prefix}.{tbl}"
        ), params![scope_key, kind])?;
    }

    tx.execute(
        &format!("INSERT INTO secret_lineage SELECT ?1,* FROM {schema_prefix}.secret_lineage"),
        [scope_key],
    )?;
    tx.execute(
        &format!("INSERT INTO secret_sightings SELECT ?1,* FROM {schema_prefix}.secret_sightings"),
        [scope_key],
    )?;
    tx.execute(
        &format!("INSERT INTO session_buffers SELECT ?1,* FROM {schema_prefix}.session_buffers"),
        [scope_key],
    )?;
    tx.execute(&format!("INSERT INTO container_drift_files SELECT ?1,* FROM {schema_prefix}.container_drift_files"), [scope_key])?;
    tx.execute(&format!("INSERT INTO horizontal_relations SELECT ?1,* FROM {schema_prefix}.horizontal_relations"), [scope_key])?;
    tx.execute(
        &format!(
            "INSERT INTO cross_layer_chains SELECT ?1,* FROM {schema_prefix}.cross_layer_chains"
        ),
        [scope_key],
    )?;
    tx.execute(
        &format!("INSERT INTO timeline_events SELECT ?1,* FROM {schema_prefix}.timeline_events"),
        [scope_key],
    )?;
    tx.execute(&format!("INSERT INTO indicator_evidence(scope_key,indicator_evidence_id,indicator_kind,indicator_value,socket_id,session_id,drift_id) SELECT ?1,indicator_evidence_id,indicator_kind,indicator_value,socket_id,session_id,drift_id FROM {schema_prefix}.indicator_evidence"), [scope_key])?;

    Ok(())
}

/// Merge multiple completed node directories + cluster-synthesized staging tables into a clean 49-table v12 cluster DB.
pub(crate) fn seal_cluster_staging_into_v12(
    v12: &mut Connection,
    staging_path: &Path,
    node_dirs: &[(String, &Path)],
    started_at: &str,
    finished_at: &str,
    run_id: &str,
) -> Result<()> {
    v12.execute(
        "ATTACH DATABASE ? AS stg",
        [staging_path.to_string_lossy().as_ref()],
    )?;
    let mut global_sock_id_by_loc: HashMap<(String, String), i64> = HashMap::new();
    let mut next_global_sock_id: i64 = 1;
    let res = (|| -> Result<()> {
        let tx = v12.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO analysis_runs(
                run_id,capture_id,started_at,ended_at,overall_status,boot_id,node_name,kernel_release,
                view_state,dashboard_view_state,catalog_complete,engine_runs_json,artifacts_json,translation_json,post_analysis_hash_verified,summary_json_path
             )
             SELECT run_id, run_id, started_at, ?1, overall_status, boot_id, node_name, kernel_release,
                    'building','building',0,'[]','[]',translation_json,post_analysis_hash_verified,summary_json_path
             FROM stg.analysis_runs LIMIT 1",
            [finished_at],
        )?;

        let engine_runs_json = serde_json::to_string(
            &tx.prepare("SELECT engine_name,run_id,status,started_at,ended_at,error_count,warning_count,detail_manifest_json FROM stg.engine_runs ORDER BY engine_name")?
                .query_map([], |r| {
                    Ok(json!({
                        "engine_name": r.get::<_, String>(0)?,
                        "run_id": r.get::<_, String>(1)?,
                        "status": r.get::<_, String>(2)?,
                        "started_at": r.get::<_, String>(3)?,
                        "ended_at": r.get::<_, Option<String>>(4)?,
                        "error_count": r.get::<_, i64>(5)?,
                        "warning_count": r.get::<_, i64>(6)?,
                        "detail_manifest_json": r.get::<_, Option<String>>(7)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )?;
        let artifacts_json = serde_json::to_string(
            &tx.prepare("SELECT path,kind,sha256,size_bytes FROM stg.artifacts ORDER BY path")?
                .query_map([], |r| {
                    Ok(json!({
                        "path": r.get::<_, String>(0)?,
                        "kind": r.get::<_, String>(1)?,
                        "sha256": r.get::<_, String>(2)?,
                        "size_bytes": r.get::<_, i64>(3)?,
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        )?;
        tx.execute(
            "UPDATE analysis_runs SET engine_runs_json=?1, artifacts_json=?2 WHERE run_id=?3",
            params![engine_runs_json, artifacts_json, run_id],
        )?;

        // Register real worker nodes in `capture_nodes` (no synthetic `'__cluster__'` sentinel row).
        tx.execute(
            "INSERT INTO capture_nodes(node_id,node_name,boot_id,kernel_release,capture_started_utc,capture_finished_utc,capture_policy,atomic,poddump_count,sub_output_dir,policy_summary_json)
             SELECT node_id,node_name,boot_id,kernel_release,capture_started_utc,capture_finished_utc,capture_policy,atomic,poddump_count,sub_output_dir,policy_summary_json
             FROM stg.capture_nodes",
            [],
        )?;

        {
            let mut s =
                tx.prepare("SELECT detail_file, json_pointer, id FROM stg.kernel_sockets")?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let df: String = r.get(0)?;
                let jp: String = r.get(1)?;
                let id: i64 = r.get(2)?;
                next_global_sock_id = next_global_sock_id.max(id + 1);
                global_sock_id_by_loc.insert((df, jp), id);
            }
        }

        // Project cluster-level synthesized operational tables once (`scope_key = '__cluster__'`).
        copy_operational_tables(&tx, "stg", "__cluster__")?;
        tx.commit()?;
        Ok(())
    })();
    v12.execute_batch("DETACH DATABASE stg")?;
    res?;

    // Copy each node's completed per-node inventory into cluster's 49 STRICT tables.
    for (slug, node_dir) in node_dirs {
        let src_db = node_dir.join("analysis.db");
        ensure!(
            src_db.is_file(),
            "Missing node catalog {}",
            src_db.display()
        );
        v12.execute(
            "ATTACH DATABASE ? AS nsrc",
            [src_db.to_string_lossy().as_ref()],
        )?;
        let merge_res = (|| -> Result<()> {
            let ver: i64 = v12.query_row("PRAGMA nsrc.user_version", [], |r| r.get(0))?;
            let tx = v12.transaction()?;
            let sub_prefix = format!("nodes/{slug}/");
            let key_prefix = format!("{slug}:");
            let nnode_name: String = tx
                .query_row(
                    "SELECT node_name FROM capture_nodes WHERE node_id=?1 LIMIT 1",
                    [slug],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| slug.to_string());
            let mut sock_id_map: HashMap<i64, i64> = HashMap::new();

            if ver >= 12 {
                tx.execute(
                    "UPDATE capture_nodes
                     SET capture_started_ns=(SELECT capture_started_ns FROM nsrc.capture_nodes WHERE node_id != '__cluster__' LIMIT 1),
                         capture_ended_ns=(SELECT capture_ended_ns FROM nsrc.capture_nodes WHERE node_id != '__cluster__' LIMIT 1)
                     WHERE node_id=?1",
                    [slug],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO inputs(node_id,input_id,run_id,input_kind,file_path,sha256,size_bytes,captured_started_at,captured_ended_at,capture_started_ns,capture_ended_ns,clock_domain,capture_status,address_space,target_id,inventory_status,inventory_detail)
                     SELECT ?1,input_id,?2,input_kind,file_path,sha256,size_bytes,captured_started_at,captured_ended_at,capture_started_ns,capture_ended_ns,clock_domain,capture_status,address_space,target_id,inventory_status,inventory_detail
                     FROM nsrc.inputs",
                    params![slug, run_id],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO diagnostics(node_id,id,entry_kind,engine_name,severity,code,target_id,address,message,detail_json)
                     SELECT ?1,id,entry_kind,engine_name,severity,code,
                            CASE WHEN target_id IS NOT NULL AND NOT (entry_kind='capability' AND code IN ('control_sockets','share_host','host_access')) THEN ?2||target_id ELSE target_id END,
                            address,message,detail_json
                     FROM nsrc.diagnostics",
                    params![slug, &key_prefix],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO record_refs(node_id,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,source_file_offset,address_space,address_be,sha256,source_file,source_pointer,schema_version)
                     SELECT ?1,record_id,kind,engine,target_id,input_id,
                            CASE WHEN path GLOB 'blobs/recovered/*' OR path GLOB 'nodes/*' THEN path ELSE ?2||path END,
                            byte_offset,byte_length,source_file_offset,address_space,address_be,sha256,source_file,source_pointer,schema_version
                     FROM nsrc.record_refs",
                    params![slug, &sub_prefix],
                )?;

                let copy_memory_and_kernel = [
                    "memory_regions",
                    "memory_manifest_gaps",
                    "memory_extents",
                    "elf_notes",
                    "elf_file_mappings",
                    "elf_threads",
                    "kernel_type_layouts",
                    "kernel_structures",
                    "kernel_field_reads",
                    "kernel_field_spans",
                    "kernel_files",
                    "kernel_file_extents",
                    "kernel_net_tables",
                    "slab_records",
                    "kernel_events",
                    "code_units",
                    "code_ranges",
                    "goroutines",
                    "runtime_objects",
                    "runtime_roots",
                    "runtime_artifacts",
                    "evidence_links",
                ];
                for tbl in copy_memory_and_kernel {
                    let cols: Vec<String> = tx
                        .prepare(&format!("PRAGMA nsrc.table_info({tbl})"))?
                        .query_map([], |r| r.get::<_, String>(1))?
                        .collect::<rusqlite::Result<_>>()?;
                    let non_node_cols: Vec<_> = cols
                        .iter()
                        .filter(|c| c.as_str() != "node_id")
                        .map(|c| format!("\"{c}\""))
                        .collect();
                    let col_list = non_node_cols.join(",");
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO \"{tbl}\"(\"node_id\",{col_list}) SELECT ?1,{col_list} FROM nsrc.\"{tbl}\""
                        ),
                        [slug],
                    )?;
                }

                // Prefix cluster processes + dependent FKs so untouched `a910bec` / `kkudrok_GUI`
                // matches `{slug}:{pk}` / `{slug}:{tid}` directly without node_local tables.
                tx.execute(
                    "INSERT OR IGNORE INTO processes(
                        node_id,process_key,target_id,task_address,host_pid,host_tgid,ppid,comm,starttime_ticks,
                        pod_name,pod_namespace,pod_uid,container_id,container_name,cgroup_path,core_input_id,
                        match_status,attribution_basis,runtime_family,runtime_version,runtime_kind,sections_json,
                        detail_file,json_pointer,node_name
                     )
                     SELECT ?1,?2||process_key,
                            CASE WHEN target_id IS NOT NULL THEN ?2||target_id END,
                            task_address,host_pid,host_tgid,ppid,comm,starttime_ticks,
                            pod_name,pod_namespace,pod_uid,container_id,container_name,cgroup_path,
                            CASE WHEN core_input_id IS NOT NULL THEN ?2||core_input_id END,
                            match_status,attribution_basis,runtime_family,runtime_version,runtime_kind,sections_json,
                            CASE WHEN detail_file GLOB 'nodes/*' THEN detail_file ELSE ?3||detail_file END,
                            json_pointer,?4
                     FROM nsrc.processes",
                    params![slug, &key_prefix, &sub_prefix, &nnode_name],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO process_attribution_candidates(
                        node_id,target_id,candidate_key,host_pid,core_starttime_ticks,kernel_process_key,
                        kernel_starttime_ticks,task_address,candidate_status,basis
                     )
                     SELECT ?1,?2||target_id,candidate_key,host_pid,core_starttime_ticks,
                            CASE WHEN kernel_process_key IS NOT NULL THEN ?2||kernel_process_key END,
                            kernel_starttime_ticks,task_address,candidate_status,basis
                     FROM nsrc.process_attribution_candidates",
                    params![slug, &key_prefix],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO kernel_threads(
                        node_id,id,process_key,tid,task_address,comm,rip,rsp,rbp,syscall_name,syscall_status,
                        vma_path,vma_perms,is_anonymous_exec,exe_path,exe_unlinked,backing_status,target_fd,
                        target_file_address,syscall_buffers_json,source,detail_file,json_pointer
                     )
                     SELECT ?1,id,?2||process_key,tid,task_address,comm,rip,rsp,rbp,syscall_name,syscall_status,
                            vma_path,vma_perms,is_anonymous_exec,exe_path,exe_unlinked,backing_status,target_fd,
                            target_file_address,syscall_buffers_json,source,
                            CASE WHEN detail_file GLOB 'nodes/*' THEN detail_file ELSE ?3||detail_file END,
                            json_pointer
                     FROM nsrc.kernel_threads",
                    params![slug, &key_prefix, &sub_prefix],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO kernel_vmas(
                        node_id,id,process_key,host_pid,start_va,end_va,flags,perms,file_path,inode_address,
                        unlinked,is_anon_exec,file_path_basis,file_path_error,anomaly_kind,pod_uid,comm,
                        modified_pages,anomaly_preview_hex,anomaly_detail_json
                     )
                     SELECT ?1,id,?2||process_key,host_pid,start_va,end_va,flags,perms,file_path,inode_address,
                            unlinked,is_anon_exec,file_path_basis,file_path_error,anomaly_kind,pod_uid,comm,
                            modified_pages,anomaly_preview_hex,anomaly_detail_json
                     FROM nsrc.kernel_vmas",
                    params![slug, &key_prefix],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO kernel_fds(
                        node_id,id,process_key,observed_process_key,host_pid,fd,file_address,kind,path,
                        inode_address,inode_number,sk_address,filesystem_magic,unlinked,superblock_address,
                        mapping_address,resource_id,resource_kind,detail_file,json_pointer,binding_pointer
                     )
                     SELECT ?1,id,?2||process_key,
                            CASE WHEN observed_process_key IS NOT NULL THEN ?2||observed_process_key END,
                            host_pid,fd,file_address,kind,path,inode_address,inode_number,sk_address,
                            filesystem_magic,unlinked,superblock_address,mapping_address,resource_id,resource_kind,
                            CASE WHEN detail_file GLOB 'nodes/*' THEN detail_file ELSE ?3||detail_file END,
                            json_pointer,binding_pointer
                     FROM nsrc.kernel_fds",
                    params![slug, &key_prefix, &sub_prefix],
                )?;

                tx.execute(
                    "INSERT OR IGNORE INTO memory_resource_files(
                        node_id,fd_row_id,input_id,fd_number,file_key,resource_id,status,target_type,target_address,
                        f_op_symbol,core_started_ns,core_ended_ns,lime_started_ns,lime_ended_ns,capture_time_relation,capture_skew_ns
                     )
                     SELECT ?1,fd_row_id,input_id,fd_number,file_key,resource_id,status,target_type,target_address,
                            f_op_symbol,core_started_ns,core_ended_ns,lime_started_ns,lime_ended_ns,capture_time_relation,capture_skew_ns
                     FROM nsrc.memory_resource_files",
                    [slug],
                )?;

                // Map per-node `kernel_socket_entries` IDs to cluster global socket IDs matching `indicator_evidence`.
                {
                    let mut s = tx.prepare(
                        "SELECT id,socket_lifecycle,sock_address,file_address,inode_number,netns_address,netns_inum,
                                family,protocol,state,src_ip,src_port,dst_ip,dst_port,unix_path,owner_pids_json,
                                receive_unread_bytes,send_not_sent_bytes,send_unacknowledged_bytes,peer_receive_window_bytes,
                                queued_bytes,copied_seq,rcv_nxt,write_seq,snd_nxt,snd_una,snd_wnd,packets_out,
                                tw_substate,payload_recovered_bytes,payload_status,payload_preview_utf8,payload_preview_hex,
                                detail_file,json_pointer
                         FROM nsrc.kernel_socket_entries ORDER BY id",
                    )?;
                    let mut rows = s.query([])?;
                    let mut ins_sock = tx.prepare_cached(
                        "INSERT OR REPLACE INTO kernel_socket_entries(
                            node_id,id,socket_lifecycle,sock_address,file_address,inode_number,netns_address,netns_inum,
                            family,protocol,state,src_ip,src_port,dst_ip,dst_port,unix_path,owner_pids_json,
                            receive_unread_bytes,send_not_sent_bytes,send_unacknowledged_bytes,peer_receive_window_bytes,
                            queued_bytes,copied_seq,rcv_nxt,write_seq,snd_nxt,snd_una,snd_wnd,packets_out,
                            tw_substate,payload_recovered_bytes,payload_status,payload_preview_utf8,payload_preview_hex,
                            detail_file,json_pointer
                         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36)",
                    )?;
                    while let Some(r) = rows.next()? {
                        let old_id: i64 = r.get(0)?;
                        let lifecycle: String = r.get(1)?;
                        let df: String = r.get(33)?;
                        let jp: String = r.get(34)?;
                        let cluster_df = if df.starts_with("nodes/") {
                            df
                        } else {
                            format!("{sub_prefix}{df}")
                        };
                        let new_id = if lifecycle == "live" {
                            if let Some(&gid) =
                                global_sock_id_by_loc.get(&(cluster_df.clone(), jp.clone()))
                            {
                                gid
                            } else {
                                let id = next_global_sock_id;
                                next_global_sock_id += 1;
                                id
                            }
                        } else {
                            let id = next_global_sock_id;
                            next_global_sock_id += 1;
                            id
                        };
                        sock_id_map.insert(old_id, new_id);
                        ins_sock.execute(params![
                            slug,
                            new_id,
                            lifecycle,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<i64>>(6)?,
                            r.get::<_, Option<String>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<i64>>(11)?,
                            r.get::<_, Option<String>>(12)?,
                            r.get::<_, Option<i64>>(13)?,
                            r.get::<_, Option<String>>(14)?,
                            r.get::<_, Option<String>>(15)?,
                            r.get::<_, Option<i64>>(16)?,
                            r.get::<_, Option<i64>>(17)?,
                            r.get::<_, Option<i64>>(18)?,
                            r.get::<_, Option<i64>>(19)?,
                            r.get::<_, Option<i64>>(20)?,
                            r.get::<_, Option<i64>>(21)?,
                            r.get::<_, Option<i64>>(22)?,
                            r.get::<_, Option<i64>>(23)?,
                            r.get::<_, Option<i64>>(24)?,
                            r.get::<_, Option<i64>>(25)?,
                            r.get::<_, Option<i64>>(26)?,
                            r.get::<_, Option<i64>>(27)?,
                            r.get::<_, Option<i64>>(28)?,
                            r.get::<_, Option<i64>>(29)?,
                            r.get::<_, Option<String>>(30)?,
                            r.get::<_, Option<String>>(31)?,
                            r.get::<_, Option<String>>(32)?,
                            cluster_df,
                            jp,
                        ])?;
                    }
                }

                {
                    let mut s = tx.prepare(
                        "SELECT socket_id,owner_key,sock_address,process_key,host_pid,starttime_ticks,fd,fd_row_id,file_address,pod_uid,ownership_kind,ownership_status,basis
                         FROM nsrc.socket_process_owners",
                    )?;
                    let mut rows = s.query([])?;
                    let mut ins = tx.prepare_cached(
                        "INSERT OR IGNORE INTO socket_process_owners(
                            node_id,socket_id,owner_key,sock_address,process_key,host_pid,starttime_ticks,fd,fd_row_id,file_address,pod_uid,ownership_kind,ownership_status,basis
                         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    )?;
                    while let Some(r) = rows.next()? {
                        let old_sid: i64 = r.get(0)?;
                        let new_sid = *sock_id_map.get(&old_sid).unwrap_or(&old_sid);
                        let pk: Option<String> = r.get(3)?;
                        ins.execute(params![
                            slug,
                            new_sid,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            pk.map(|p| if p.starts_with(&key_prefix) {
                                p
                            } else {
                                format!("{key_prefix}{p}")
                            }),
                            r.get::<_, i64>(4)?,
                            r.get::<_, Option<i64>>(5)?,
                            r.get::<_, Option<i64>>(6)?,
                            r.get::<_, Option<i64>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, String>(10)?,
                            r.get::<_, String>(11)?,
                            r.get::<_, String>(12)?,
                        ])?;
                    }
                }

                {
                    let mut s = tx.prepare(
                        "SELECT socket_id,sock_address,sk_filter_status,filter_presence,sk_filter_address,bpf_prog_address,filter_kind,prog_type,prog_id,prog_tag_hex,jited,jited_len,converted_insn_len,orig_fprog_address,orig_insn_len,orig_filter_address,orig_bytecode_byte_len,orig_bytecode_pa,orig_bytecode_source_offset,orig_bytecode_hex,orig_bytecode_sha256,bytecode_status,decoded_summary,owner_count,primary_process_key,primary_host_pid,primary_fd,primary_pod_uid,interpretation_limit
                         FROM nsrc.kernel_socket_filters",
                    )?;
                    let mut rows = s.query([])?;
                    let mut ins = tx.prepare_cached(
                        "INSERT OR IGNORE INTO kernel_socket_filters(
                            node_id,socket_id,sock_address,sk_filter_status,filter_presence,sk_filter_address,bpf_prog_address,filter_kind,prog_type,prog_id,prog_tag_hex,jited,jited_len,converted_insn_len,orig_fprog_address,orig_insn_len,orig_filter_address,orig_bytecode_byte_len,orig_bytecode_pa,orig_bytecode_source_offset,orig_bytecode_hex,orig_bytecode_sha256,bytecode_status,decoded_summary,owner_count,primary_process_key,primary_host_pid,primary_fd,primary_pod_uid,interpretation_limit
                         ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)",
                    )?;
                    while let Some(r) = rows.next()? {
                        let old_sid: i64 = r.get(0)?;
                        let new_sid = *sock_id_map.get(&old_sid).unwrap_or(&old_sid);
                        let pk: Option<String> = r.get(24)?;
                        ins.execute(params![
                            slug,
                            new_sid,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, Option<i64>>(7)?,
                            r.get::<_, Option<i64>>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<i64>>(10)?,
                            r.get::<_, Option<i64>>(11)?,
                            r.get::<_, Option<i64>>(12)?,
                            r.get::<_, Option<String>>(13)?,
                            r.get::<_, Option<i64>>(14)?,
                            r.get::<_, Option<String>>(15)?,
                            r.get::<_, Option<i64>>(16)?,
                            r.get::<_, Option<String>>(17)?,
                            r.get::<_, Option<i64>>(18)?,
                            r.get::<_, Option<String>>(19)?,
                            r.get::<_, Option<String>>(20)?,
                            r.get::<_, String>(21)?,
                            r.get::<_, Option<String>>(22)?,
                            r.get::<_, i64>(23)?,
                            pk.map(|p| if p.starts_with(&key_prefix) {
                                p
                            } else {
                                format!("{key_prefix}{p}")
                            }),
                            r.get::<_, Option<i64>>(25)?,
                            r.get::<_, Option<i64>>(26)?,
                            r.get::<_, Option<String>>(27)?,
                            r.get::<_, String>(28)?,
                        ])?;
                    }
                }

                tx.execute(
                    "INSERT OR IGNORE INTO memory_resource_bindings(
                        node_id,binding_id,verified_fd_row_id,engine,target_id,process_key,resource_id,fd_number,
                        binding_kind,status,confidence,reason,artifact_id,object_id,record_id
                     )
                     SELECT ?1,binding_id,verified_fd_row_id,engine,target_id,?2||process_key,resource_id,fd_number,
                            binding_kind,status,confidence,reason,artifact_id,object_id,record_id
                     FROM nsrc.memory_resource_bindings",
                    params![slug, &key_prefix],
                )?;

                // Prefix node-local evidence pack paths (`nodes/<slug>/...`) while deduplicating shared `blobs/recovered/*`.
                tx.execute(
                    "INSERT OR IGNORE INTO evidence_packs(pack_path,byte_offset,encoding,raw_byte_length,sha256,data)
                     SELECT CASE WHEN pack_path GLOB 'blobs/recovered/*' THEN pack_path ELSE ?1||pack_path END,
                            byte_offset,encoding,raw_byte_length,sha256,data
                     FROM nsrc.evidence_packs",
                    [&sub_prefix],
                )?;
            } else {
                // Legacy v4/v9/v10/v11 sub-node directory merge fallback: project via node DB + node dir.
                result_store::save_packs(&tx, node_dir, &sub_prefix, false)?;
                let nsrc_has = |tbl: &str| -> bool {
                    tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM nsrc.sqlite_schema WHERE type='table' AND name=?1)",
                        [tbl],
                        |r| r.get(0),
                    )
                    .unwrap_or(false)
                };
                if nsrc_has("inputs") {
                    let mut ns = tx.prepare("SELECT input_id,input_kind,file_path,sha256,size_bytes,captured_started_at,captured_ended_at,capture_status FROM nsrc.inputs")?;
                    let mut rows = ns.query([])?;
                    let mut ins = tx.prepare_cached(
                        "INSERT OR IGNORE INTO inputs(node_id,input_id,run_id,input_kind,file_path,sha256,size_bytes,captured_started_at,captured_ended_at,capture_started_ns,capture_ended_ns,clock_domain,capture_status)
                         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'wall_realtime_ns',?12)",
                    )?;
                    while let Some(r) = rows.next()? {
                        let sa: Option<String> = r.get(5)?;
                        let ea: Option<String> = r.get(6)?;
                        ins.execute(params![
                            slug,
                            r.get::<_, String>(0)?,
                            run_id,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            sa,
                            ea,
                            parse_timestamp_ns(sa.as_deref()),
                            parse_timestamp_ns(ea.as_deref()),
                            r.get::<_, String>(7)?,
                        ])?;
                    }
                }
                if nsrc_has("record_refs") {
                    let has_v12_ref_cols = tx
                        .prepare("PRAGMA nsrc.table_info(record_refs)")?
                        .query_map([], |r| r.get::<_, String>(1))?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                        .iter()
                        .any(|c| c == "source_file_offset");
                    if has_v12_ref_cols {
                        tx.execute(
                            "INSERT OR IGNORE INTO record_refs(node_id,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,source_file_offset,address_space,address_be,sha256,source_file,source_pointer,schema_version)
                             SELECT ?1,record_id,kind,engine,target_id,input_id,
                                    CASE WHEN path GLOB 'blobs/recovered/*' THEN path ELSE ?2||path END,
                                    byte_offset,byte_length,source_file_offset,address_space,address_be,sha256,source_file,source_pointer,schema_version
                             FROM nsrc.record_refs",
                            params![slug, &sub_prefix],
                        )?;
                    } else {
                        tx.execute(
                            "INSERT OR IGNORE INTO record_refs(node_id,record_id,kind,engine,target_id,input_id,path,byte_offset,byte_length,sha256,source_file,source_pointer,schema_version)
                             SELECT ?1,record_id,kind,engine,target_id,input_id,
                                    CASE WHEN path GLOB 'blobs/recovered/*' THEN path ELSE ?2||path END,
                                    byte_offset,byte_length,sha256,source_file,source_pointer,schema_version
                             FROM nsrc.record_refs",
                            params![slug, &sub_prefix],
                        )?;
                    }
                }
                let nsrc_cols = |tbl: &str| -> Result<HashSet<String>> {
                    tx.prepare(&format!("PRAGMA nsrc.table_info({tbl})"))?
                        .query_map([], |r| r.get::<_, String>(1))?
                        .collect::<rusqlite::Result<HashSet<_>>>()
                        .map_err(Into::into)
                };
                if nsrc_has("processes") {
                    let cols = nsrc_cols("processes")?;
                    let c = |name: &str, default: &str| -> String {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("{default} AS \"{name}\"")
                        }
                    };
                    let tid = if cols.contains("target_id") {
                        "CASE WHEN target_id IS NOT NULL THEN ?2||target_id END"
                    } else {
                        "NULL"
                    };
                    let ciid = if cols.contains("core_input_id") {
                        "CASE WHEN core_input_id IS NOT NULL THEN ?2||core_input_id END"
                    } else {
                        "NULL"
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO processes(node_id,process_key,target_id,task_address,host_pid,host_tgid,ppid,comm,starttime_ticks,pod_name,pod_namespace,pod_uid,container_id,container_name,cgroup_path,core_input_id,match_status,attribution_basis,runtime_family,runtime_version,runtime_kind,detail_file,json_pointer,node_name)
                             SELECT ?1,?2||process_key,{tid},{},{},{},{},{},{},{},{},{},{},{},{},{ciid},{},match_status,{},{},{},
                                    CASE WHEN detail_file GLOB 'nodes/*' THEN detail_file ELSE ?3||detail_file END,
                                    json_pointer,?4
                             FROM nsrc.processes",
                            c("task_address", "NULL"),
                            c("host_pid", "0"),
                            c("host_tgid", "NULL"),
                            c("ppid", "NULL"),
                            c("comm", "NULL"),
                            c("starttime_ticks", "NULL"),
                            c("pod_name", "NULL"),
                            c("pod_namespace", "NULL"),
                            c("pod_uid", "NULL"),
                            c("container_id", "NULL"),
                            c("container_name", "NULL"),
                            c("cgroup_path", "NULL"),
                            c("match_status", "'unknown'"),
                            c("runtime_family", "NULL"),
                            c("runtime_version", "NULL"),
                            c("runtime_kind", "NULL"),
                        ),
                        params![slug, &key_prefix, &sub_prefix, &nnode_name],
                    )?;
                }
                if nsrc_has("kernel_fds") {
                    let cols = nsrc_cols("kernel_fds")?;
                    let obs_pk = if cols.contains("observed_process_key") {
                        "CASE WHEN observed_process_key IS NOT NULL THEN ?2||observed_process_key END"
                    } else {
                        "NULL"
                    };
                    let c = |name: &str| -> String {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("NULL AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO kernel_fds(node_id,id,process_key,observed_process_key,host_pid,fd,file_address,kind,path,inode_address,inode_number,sk_address,filesystem_magic,unlinked,superblock_address,mapping_address,detail_file,json_pointer)
                             SELECT ?1,id,?2||process_key,{obs_pk},host_pid,fd,file_address,kind,path,inode_address,inode_number,sk_address,{},{},{},{},
                                    CASE WHEN detail_file GLOB 'nodes/*' THEN detail_file ELSE ?3||detail_file END,
                                    json_pointer
                             FROM nsrc.kernel_fds",
                            c("filesystem_magic"),
                            c("unlinked"),
                            c("superblock_address"),
                            c("mapping_address"),
                        ),
                        params![slug, &key_prefix, &sub_prefix],
                    )?;
                }
                if nsrc_has("kernel_sockets") {
                    let mut s = tx.prepare(
                        "SELECT id,sock_address,file_address,inode_number,netns_inum,family,protocol,state,src_ip,src_port,dst_ip,dst_port,unix_path,owner_pids_json,detail_file,json_pointer FROM nsrc.kernel_sockets ORDER BY id",
                    )?;
                    let mut rows = s.query([])?;
                    let mut ins = tx.prepare_cached(
                        "INSERT OR IGNORE INTO kernel_socket_entries(node_id,id,socket_lifecycle,sock_address,file_address,inode_number,netns_inum,family,protocol,state,src_ip,src_port,dst_ip,dst_port,unix_path,owner_pids_json,detail_file,json_pointer)
                         VALUES(?1,?2,'live',?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
                    )?;
                    while let Some(r) = rows.next()? {
                        let df: String = r.get(14)?;
                        let jp: String = r.get(15)?;
                        let cluster_df = if df.starts_with("nodes/") {
                            df
                        } else {
                            format!("{sub_prefix}{df}")
                        };
                        let new_id = if let Some(&gid) =
                            global_sock_id_by_loc.get(&(cluster_df.clone(), jp.clone()))
                        {
                            gid
                        } else {
                            let id = next_global_sock_id;
                            next_global_sock_id += 1;
                            id
                        };
                        ins.execute(params![
                            slug,
                            new_id,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, Option<i64>>(4)?,
                            r.get::<_, Option<String>>(5)?,
                            r.get::<_, Option<String>>(6)?,
                            r.get::<_, Option<String>>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<i64>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                            r.get::<_, Option<i64>>(11)?,
                            r.get::<_, Option<String>>(12)?,
                            r.get::<_, Option<String>>(13)?,
                            cluster_df,
                            jp,
                        ])?;
                    }
                }
                if nsrc_has("kernel_files_dcache") {
                    let cols = nsrc_cols("kernel_files_dcache")?;
                    let c = |name: &str| {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("NULL AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO kernel_files(node_id,file_id,origin_kind,path,inode_address,inode_number,size_bytes,cached_pages,cached_bytes,status,detail_file,line_number,byte_offset,byte_length)
                             SELECT ?1,file_id,'dcache',path,{},{},{},{},{},{},{},{},{},{}
                             FROM nsrc.kernel_files_dcache",
                            c("inode_address"), c("inode_number"), c("size_bytes"), c("cached_pages"), c("cached_bytes"),
                            c("status"), c("detail_file"), c("line_number"), c("byte_offset"), c("byte_length"),
                        ),
                        [slug],
                    )?;
                }
                if nsrc_has("cached_file_extents") {
                    tx.execute(
                        "INSERT OR IGNORE INTO kernel_file_extents(node_id,file_id,file_offset,physical_address,byte_length,content_sha256,read_error)
                         SELECT ?1,file_id,file_offset,physical_address,byte_length,content_sha256,read_error
                         FROM nsrc.cached_file_extents",
                        [slug],
                    )?;
                }
                if nsrc_has("runtime_objects") {
                    let cols = nsrc_cols("runtime_objects")?;
                    let c = |name: &str| {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("NULL AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO runtime_objects(node_id,object_id,engine,target_id,input_id,address,type_name,object_kind,status,record_id)
                             SELECT ?1,object_id,engine,target_id,input_id,address,{},object_kind,status,record_id
                             FROM nsrc.runtime_objects",
                            c("type_name"),
                        ),
                        [slug],
                    )?;
                }
                if nsrc_has("goroutines") {
                    let cols = nsrc_cols("goroutines")?;
                    let c = |name: &str, d: &str| {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("{d} AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO goroutines(node_id,id,target_id,goid,g_address,atomicstatus,status_label,waitreason,top_func_name,top_pc,stack_lo,stack_hi,frame_count,detail_file,json_pointer)
                             SELECT ?1,id,target_id,goid,{},{},{},{},{},{},{},{},{},{},{}
                             FROM nsrc.goroutines",
                            c("g_address", "NULL"), c("atomicstatus", "NULL"), c("status_label", "NULL"),
                            c("waitreason", "NULL"), c("top_func_name", "NULL"), c("top_pc", "NULL"),
                            c("stack_lo", "NULL"), c("stack_hi", "NULL"), c("frame_count", "0"),
                            c("detail_file", "''"), c("json_pointer", "''"),
                        ),
                        [slug],
                    )?;
                }
                if nsrc_has("code_units") {
                    let cols = nsrc_cols("code_units")?;
                    let c = |name: &str| {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("NULL AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO code_units(node_id,unit_id,engine,target_id,input_id,module_id,name,kind,record_id,source_file,source_line,dialect)
                             SELECT ?1,unit_id,engine,target_id,input_id,module_id,name,kind,record_id,{},{},{}
                             FROM nsrc.code_units",
                            c("source_file"), c("source_line"), c("dialect"),
                        ),
                        [slug],
                    )?;
                }
                if nsrc_has("code_ranges") {
                    tx.execute(
                        "INSERT OR IGNORE INTO code_ranges(node_id,unit_id,ordinal,address_space,start_addr,end_addr)
                         SELECT ?1,unit_id,ordinal,address_space,start_addr,end_addr FROM nsrc.code_ranges",
                        [slug],
                    )?;
                }
                if nsrc_has("runtime_resource_bindings") {
                    let cols = nsrc_cols("runtime_resource_bindings")?;
                    let c = |name: &str| {
                        if cols.contains(name) {
                            format!("\"{name}\"")
                        } else {
                            format!("NULL AS \"{name}\"")
                        }
                    };
                    tx.execute(
                        &format!(
                            "INSERT OR IGNORE INTO memory_resource_bindings(node_id,binding_id,engine,target_id,process_key,resource_id,fd_number,binding_kind,status,confidence,reason,artifact_id,object_id,record_id)
                             SELECT ?1,binding_id,engine,target_id,
                                    ?2||coalesce((SELECT p.process_key FROM nsrc.processes p WHERE p.target_id=runtime_resource_bindings.target_id LIMIT 1), runtime_resource_bindings.target_id),
                                    {},{},binding_kind,status,{},{},{},{},record_id
                             FROM nsrc.runtime_resource_bindings",
                            c("resource_id"), c("fd_number"), c("confidence"), c("reason"), c("artifact_id"), c("object_id"),
                        ),
                        params![slug, &key_prefix],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })();
        v12.execute_batch("DETACH DATABASE nsrc")?;
        merge_res?;
    }

    let _ = started_at;
    let tx = v12.transaction()?;
    tx.execute(
        "UPDATE analysis_runs SET view_state='complete', dashboard_view_state='complete', catalog_complete=1 WHERE run_id=?1",
        [run_id],
    )?;
    let fk_err: i64 = tx.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
        r.get(0)
    })?;
    ensure!(
        fk_err == 0,
        "Schema v12 cluster seal detected {fk_err} foreign key violations"
    );
    tx.commit()?;
    v12.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")?;
    Ok(())
}
