//! Recover cached page-cache files from LiME physical memory via recorded dcache extents.

use anyhow::{Context, Result};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::{
    normalize_file_byte_ranges, subtract_file_byte_ranges, FileByteRange,
};
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct ExportedExtentRun {
    pub file_offset: u64,
    pub length: u64,
    pub output_path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MissingGapRange {
    pub file_offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveFileResult {
    pub file_id: String,
    pub path: String,
    pub status: String,
    pub kernel_dump_dir: String,
    pub output_dir: String,
    pub written_files: Vec<String>,
    pub runs: Vec<ExportedExtentRun>,
    pub missing_gaps: Vec<MissingGapRange>,
    pub recovered_bytes: u64,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub report_path: String,
    pub output_limit_reached: bool,
    pub available_but_not_exported: Vec<MissingGapRange>,
    pub read_failures: Vec<RecoveryReadFailure>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryReadFailure {
    pub file_offset: u64,
    pub physical_address: u64,
    pub length: u64,
    pub reason: String,
}

#[derive(Debug, Clone)]
struct ExtentRaw {
    file_offset: u64,
    phys_addr: u64,
    length: u64,
}

fn sanitize_filename(raw_path: &str, file_id: &str) -> String {
    let base = Path::new(raw_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.eq_ignore_ascii_case("report.json")
    {
        let safe_id: String = file_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("file_{safe_id}.bin")
    } else {
        trimmed.to_string()
    }
}

fn parse_u64_json(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(s) = v.as_str() {
        let s = s.trim();
        if let Some(hex_s) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            return u64::from_str_radix(hex_s, 16).ok();
        }
        return s.parse::<u64>().ok();
    }
    None
}

fn read_jsonl_record(
    pack_path: &Path,
    byte_offset: Option<i64>,
    byte_length: Option<i64>,
    line_number: Option<i64>,
    target_file_id: &str,
) -> Result<Value> {
    let mut f = File::open(pack_path)
        .with_context(|| format!("Failed to open dcache JSONL pack {}", pack_path.display()))?;
    let is_target = |record: &Value| match &record["file_id"] {
        Value::String(id) => id == target_file_id,
        Value::Number(id) => id.to_string() == target_file_id,
        _ => false,
    };
    if let (Some(off), Some(len)) = (byte_offset, byte_length) {
        if off >= 0 && len > 0 && (off as u64).saturating_add(len as u64) <= f.metadata()?.len() {
            f.seek(SeekFrom::Start(off as u64))?;
            let record = serde_json::from_reader::<_, Value>((&mut f).take(len as u64));
            if let Some(v) = record.ok().filter(&is_target) {
                return Ok(v);
            }
        }
    }
    f.seek(SeekFrom::Start(0))?;
    let mut reader = BufReader::new(f);
    if let Some(index) = line_number
        .and_then(|n| usize::try_from(n).ok())
        .and_then(|n| n.checked_sub(1))
    {
        if let Some(line) = (&mut reader).lines().nth(index).transpose()? {
            if let Some(v) = serde_json::from_str::<Value>(&line).ok().filter(&is_target) {
                return Ok(v);
            }
        }
        reader.seek(SeekFrom::Start(0))?;
    }
    for line in reader.lines() {
        if let Some(v) = serde_json::from_str::<Value>(&line?)
            .ok()
            .filter(&is_target)
        {
            return Ok(v);
        }
    }
    anyhow::bail!(
        "Could not locate record for file_id={target_file_id} in {}",
        pack_path.display()
    )
}

fn resolve_kernel_dump_dir(
    conn: &Connection,
    out_dir: &Path,
    file_id: &str,
    explicit: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(p) = explicit {
        anyhow::ensure!(
            p.exists(),
            "Specified --kernel-dump path does not exist: {}",
            p.display()
        );
        return Ok(p.to_path_buf());
    }

    // Detect node prefix if cluster DB (`slug:fid`)
    let prefix = file_id.split_once(':').map(|(p, _)| format!("{p}:"));

    let mut stmt = conn.prepare(
        "SELECT input_id, input_kind, file_path FROM inputs
         WHERE input_kind IN ('kernel_manifest', 'kernel_lime', 'kernel_ranges')",
    )?;
    let mut best: Option<PathBuf> = None;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let input_id: String = r.get(0)?;
        let input_kind: String = r.get(1)?;
        let fpath: String = r.get(2)?;
        if let Some(ref pref) = prefix {
            if !input_id.starts_with(pref) {
                continue;
            }
        }
        let candidate = PathBuf::from(&fpath);
        let dir = candidate
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        if dir.join("manifest.json").exists() {
            if input_kind == "kernel_manifest" {
                return Ok(dir);
            }
            if best.is_none() {
                best = Some(dir);
            }
        }
    }
    if let Some(d) = best {
        return Ok(d);
    }

    // Fallback to details/request.json
    let req_path = if let Some((slug, _)) = file_id.split_once(':') {
        let sub = out_dir
            .join("nodes")
            .join(slug)
            .join("details/request.json");
        if sub.exists() {
            sub
        } else {
            out_dir.join("details/request.json")
        }
    } else {
        out_dir.join("details/request.json")
    };
    if req_path.exists() {
        let bytes = fs::read(&req_path)?;
        if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
            if let Some(kd) = v.get("kernel_dump_dir").and_then(|x| x.as_str()) {
                let p = PathBuf::from(kd);
                if p.exists() {
                    return Ok(p);
                }
            }
        }
    }

    anyhow::bail!(
        "Cannot locate original kernel dump directory for file_id={file_id}; pass --kernel-dump <DIR>"
    )
}

/// Extract cached physical page extents for `file_id_or_path` into `save_to` without zero-padding missing ranges.
pub fn save_file(
    out_dir: &Path,
    file_id_or_path: &str,
    save_to: &Path,
    kernel_dump_override: Option<&Path>,
) -> Result<SaveFileResult> {
    save_file_with_limit(
        out_dir,
        file_id_or_path,
        save_to,
        kernel_dump_override,
        u64::MAX,
    )
}

fn resolve_blobs_pack_path(conn: &Connection, out_dir: &Path, file_id: &str) -> PathBuf {
    if let Some((slug, _)) = file_id.split_once(':') {
        if let Ok(sub_rel) = conn.query_row(
            "SELECT sub_output_dir FROM capture_nodes WHERE node_id = ?1 LIMIT 1",
            [slug],
            |r| r.get::<_, Option<String>>(0),
        ) {
            if let Some(rel) = sub_rel.filter(|s| !s.is_empty()) {
                let cand = out_dir.join(rel).join("blobs").join("captured.bin");
                return cand;
            }
        }
        let cand = out_dir
            .join("nodes")
            .join(slug)
            .join("blobs")
            .join("captured.bin");
        if cand.exists() {
            return cand;
        }
    }
    out_dir.join("blobs").join("captured.bin")
}

struct DriftPack<'a> {
    db: &'a Connection,
    directory: &'a Path,
    path: &'a str,
}
fn read_packed_drift_blob(pack: &DriftPack<'_>, item: &Value) -> Option<(u64, u64, Vec<u8>)> {
    let file_off = item.get("file_offset").and_then(parse_u64_json)?;
    let length = item.get("length").and_then(parse_u64_json)?;
    let pack_off = item.get("pack_offset").and_then(parse_u64_json)?;
    let pack_len = item.get("pack_length").and_then(parse_u64_json)?;
    if length == 0 || pack_len < length || pack_len > 32 * 1024 * 1024 {
        return None;
    }
    let raw = crate::result_store::read_range(
        pack.db,
        pack.directory,
        pack.path,
        pack_off,
        pack_len as usize,
    )
    .ok()?;
    if let Some(expected_sha) = item.get("sha256").and_then(|v| v.as_str()) {
        if hex::encode(Sha256::digest(&raw)) != expected_sha {
            return None;
        }
    }
    Some((file_off, length, raw))
}

#[allow(clippy::too_many_arguments)] // Page-cache and VMA reads share the same export budget and output ranges.
fn fill_from_packed_blob_list(
    pack_file: &DriftPack<'_>,
    items: &[Value],
    existing_ranges: &mut Vec<FileByteRange>,
    merged_chunks: &mut Vec<(u64, Vec<u8>)>,
    filled_ranges: &mut Vec<FileByteRange>,
    omitted_all: &mut Vec<MissingGapRange>,
    exported_total: &mut u64,
    budget_limit: u64,
) -> u64 {
    let mut added_bytes = 0u64;
    for item in items {
        let Some((file_off, length, raw)) = read_packed_drift_blob(pack_file, item) else {
            continue;
        };
        let gap_targets = subtract_file_byte_ranges(
            &[FileByteRange {
                start: file_off,
                end: file_off.saturating_add(length),
            }],
            existing_ranges,
        );
        if gap_targets.is_empty() {
            continue;
        }
        for g in gap_targets {
            if *exported_total >= budget_limit {
                omitted_all.push(MissingGapRange {
                    file_offset: g.start,
                    length: g.end - g.start,
                });
                continue;
            }
            let avail_budget = budget_limit - *exported_total;
            let want_len = g.end - g.start;
            let take_len = want_len.min(avail_budget);
            if take_len > 0 {
                let s_off = (g.start - file_off) as usize;
                let slice = raw[s_off..s_off + take_len as usize].to_vec();
                merged_chunks.push((g.start, slice));
                let filled = FileByteRange {
                    start: g.start,
                    end: g.start + take_len,
                };
                filled_ranges.push(filled);
                existing_ranges.push(filled);
                *existing_ranges = normalize_file_byte_ranges(existing_ranges);
                *exported_total += take_len;
                added_bytes += take_len;
            }
            if take_len < want_len {
                omitted_all.push(MissingGapRange {
                    file_offset: g.start + take_len,
                    length: want_len - take_len,
                });
            }
        }
    }
    added_bytes
}

fn load_drift_basis_for_file(conn: &Connection, file_id: &str) -> Option<Value> {
    let mut stmt = conn
        .prepare("SELECT basis_json FROM container_drift_files WHERE file_id = ?1 ORDER BY drift_id LIMIT 1")
        .ok()?;
    let basis_raw: String = stmt.query_row([file_id], |r| r.get(0)).ok()?;
    serde_json::from_str::<Value>(&basis_raw).ok()
}

pub fn save_file_with_limit(
    out_dir: &Path,
    file_id_or_path: &str,
    save_to: &Path,
    kernel_dump_override: Option<&Path>,
    max_bytes: u64,
) -> Result<SaveFileResult> {
    let db_path = out_dir.join("analysis.db");
    anyhow::ensure!(
        db_path.exists(),
        "Analysis DB not found at {}",
        db_path.display()
    );
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;

    type DcacheMatchRow = (
        String,
        String,
        i64,
        String,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        String,
    );
    let mut matches: Vec<DcacheMatchRow> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT file_id, path, COALESCE(size_bytes, 0), detail_file, line_number, byte_offset, byte_length, COALESCE(status, 'unknown')
             FROM kernel_files_dcache
             WHERE file_id = ?1 OR path = ?1 OR substr(file_id, -length(?1)-1) = ':' || ?1
             ORDER BY (file_id = ?1) DESC, file_id LIMIT 10",
        )?;
        let rows = stmt.query_map(params![file_id_or_path], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?;
        for r in rows {
            matches.push(r?);
        }
    }

    anyhow::ensure!(
        !matches.is_empty(),
        "No cached dcache file found matching '{file_id_or_path}'"
    );
    if matches.len() > 1 {
        // Prefer exact match if present
        if let Some(pos) = matches.iter().position(|m| m.0 == file_id_or_path) {
            let chosen = matches.swap_remove(pos);
            matches = vec![chosen];
        } else {
            let candidates: Vec<String> = matches
                .iter()
                .map(|m| format!("{} ({})", m.0, m.1))
                .collect();
            anyhow::bail!(
                "Multiple files match '{file_id_or_path}': {}; specify the full prefixed ID",
                candidates.join(", ")
            );
        }
    }

    let (file_id, vfs_path, size_bytes, detail_file, line_number, byte_offset, byte_length, status) =
        matches.into_iter().next().unwrap();

    let pack_path = out_dir.join(detail_file.trim_start_matches('/'));
    // Cluster detail files retain the original node-local file ID.
    let record_id = file_id
        .split_once(':')
        .filter(|(node, _)| detail_file.starts_with(&format!("nodes/{node}/")))
        .map_or(file_id.as_str(), |(_, local)| local);
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let source_version = if version >= 10 && record_id != file_id {
        conn.query_row("SELECT coalesce(min(source_schema_version),10) FROM node_reader_tables WHERE node_id=?",
            [file_id.split_once(':').unwrap().0],|r|r.get(0))?
    } else {
        version
    };
    let mut extents = Vec::new();
    if source_version >= 10 {
        let mut stmt=conn.prepare("SELECT file_offset,physical_address,byte_length FROM cached_file_extents WHERE file_id=? ORDER BY file_offset")?;
        extents = stmt
            .query_map([&file_id], |r| {
                Ok(ExtentRaw {
                    file_offset: r.get(0)?,
                    phys_addr: r.get(1)?,
                    length: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
    } else {
        let record = match crate::reader::read_record_at(
            &conn,
            out_dir,
            &detail_file,
            byte_offset,
            byte_length,
        ) {
            Some(record) if record["file_id"].as_str() == Some(record_id) => record,
            _ => read_jsonl_record(&pack_path, byte_offset, byte_length, line_number, record_id)?,
        };

        if let Some(arr) = record.get("extents").and_then(|x| x.as_array()) {
            for item in arr {
                let foff = item
                    .get("file_offset")
                    .and_then(parse_u64_json)
                    .context("Extent is missing file_offset")?;
                let phys = item
                    .get("phys_u64")
                    .and_then(parse_u64_json)
                    .or_else(|| item.get("phys_addr").and_then(parse_u64_json))
                    .or_else(|| item.get("physical_address").and_then(parse_u64_json))
                    .context("Extent is missing physical address")?;
                let len = item
                    .get("length")
                    .and_then(parse_u64_json)
                    .context("Extent is missing length")?;
                if len > 0 {
                    extents.push(ExtentRaw {
                        file_offset: foff,
                        phys_addr: phys,
                        length: len,
                    });
                }
            }
        }
    }
    extents.sort_by_key(|e| e.file_offset);

    let drift_basis = load_drift_basis_for_file(&conn, &file_id);
    let blobs_path = resolve_blobs_pack_path(&conn, out_dir, &file_id);
    let pack_rel = blobs_path
        .strip_prefix(out_dir)?
        .to_string_lossy()
        .replace('\\', "/");
    let pack = DriftPack {
        db: &conn,
        directory: out_dir,
        path: &pack_rel,
    };
    let budget_limit = max_bytes;
    let mut merged_chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut existing_ranges: Vec<FileByteRange> = Vec::new();
    let mut exported_total = 0u64;
    let mut vma_filled_ranges: Vec<FileByteRange> = Vec::new();
    let mut core_vma_supplement_bytes = 0u64;
    let mut omitted_all: Vec<MissingGapRange> = Vec::new();
    let mut read_failures: Vec<RecoveryReadFailure> = Vec::new();
    let mut orig_missing_ranges: Vec<FileByteRange> = Vec::new();
    let mut kdump_source_label: Option<String> = None;

    let mut used_saved_blobs = false;
    if source_version < 10 && kernel_dump_override.is_none() {
        if let Some(pc_blobs) = drift_basis
            .as_ref()
            .and_then(|v| v.get("page_cache_extent_blobs"))
            .and_then(|v| v.as_array())
            .filter(|a| !a.is_empty())
        {
            {
                let mut pc_filled: Vec<FileByteRange> = Vec::new();
                fill_from_packed_blob_list(
                    &pack,
                    pc_blobs,
                    &mut existing_ranges,
                    &mut merged_chunks,
                    &mut pc_filled,
                    &mut omitted_all,
                    &mut exported_total,
                    budget_limit,
                );
                if !pc_filled.is_empty() {
                    used_saved_blobs = true;
                    kdump_source_label = Some(format!("saved_blobs:{}", blobs_path.display()));
                    let ext_ranges: Vec<FileByteRange> = extents
                        .iter()
                        .map(|e| FileByteRange {
                            start: e.file_offset,
                            end: e.file_offset.saturating_add(e.length),
                        })
                        .collect();
                    let target_total = size_bytes.max(0) as u64;
                    let expected_space = if target_total > 0 {
                        vec![FileByteRange {
                            start: 0,
                            end: target_total,
                        }]
                    } else {
                        normalize_file_byte_ranges(&ext_ranges)
                    };
                    let mut filled_all = existing_ranges.clone();
                    for o in &omitted_all {
                        filled_all.push(FileByteRange {
                            start: o.file_offset,
                            end: o.file_offset.saturating_add(o.length),
                        });
                    }
                    orig_missing_ranges = subtract_file_byte_ranges(
                        &expected_space,
                        &normalize_file_byte_ranges(&filled_all),
                    );
                }
            }
        }
    }

    if !used_saved_blobs && extents.is_empty() && size_bytes > 0 {
        orig_missing_ranges = vec![FileByteRange {
            start: 0,
            end: size_bytes as u64,
        }];
    } else if !used_saved_blobs && !extents.is_empty() {
        let local_dir = if let Some((slug, _)) = file_id
            .split_once(':')
            .filter(|(slug, _)| detail_file.starts_with(&format!("nodes/{slug}/")))
        {
            out_dir.join("nodes").join(slug)
        } else {
            out_dir.to_owned()
        };
        let observations = local_dir.join(crate::observations::DATABASE);
        let saved =
            if source_version < 10 && kernel_dump_override.is_none() && observations.is_file() {
                Some(crate::observations::open(&observations)?)
            } else {
                None
            };
        let case = if saved.is_none() && (source_version < 10 || kernel_dump_override.is_some()) {
            Some(DumpCase::open(
                &resolve_kernel_dump_dir(&conn, out_dir, &file_id, kernel_dump_override)?,
                false,
            )?)
        } else {
            None
        };

        let selected = select_file_chunks(
            &extents,
            size_bytes.max(0) as u64,
            max_bytes,
            |phys, len| {
                if let Some(db) = &saved {
                    return crate::observations::read_file_extent(db, phys, len)
                        .map_err(|e| format!("payload_not_available: {e}"));
                }
                if source_version >= 10 && case.is_none() {
                    return crate::result_store::read_extent(&conn, &file_id, phys, len)
                        .map_err(|e| format!("payload_not_available: {e}"));
                }
                let case = case.as_ref().expect("raw source selected");
                case.read_physical(phys, len).map_err(|e| {
                    let status = case
                        .find_range(phys)
                        .map(|r| r.status.as_str())
                        .unwrap_or("outside_recorded_ram");
                    format!("payload_not_available ({status}): {e}")
                })
            },
        )?;
        merged_chunks = selected.chunks;
        existing_ranges = normalize_file_byte_ranges(
            &merged_chunks
                .iter()
                .map(|(off, bytes)| FileByteRange {
                    start: *off,
                    end: off.saturating_add(bytes.len() as u64),
                })
                .collect::<Vec<_>>(),
        );
        exported_total = merged_chunks.iter().map(|(_, b)| b.len() as u64).sum();
        omitted_all = selected.omitted;
        read_failures = selected.failures;
        orig_missing_ranges = selected
            .missing
            .iter()
            .map(|g| FileByteRange {
                start: g.file_offset,
                end: g.file_offset.saturating_add(g.length),
            })
            .collect();
        kdump_source_label = Some(
            case.as_ref()
                .map(|c| &c.directory)
                .unwrap_or(if source_version >= 10 {
                    &db_path
                } else {
                    &observations
                })
                .display()
                .to_string(),
        );
    }

    if let Some(supps) = drift_basis
        .as_ref()
        .and_then(|v| v.get("core_vma_supplement_blobs"))
        .and_then(|v| v.as_array())
    {
        core_vma_supplement_bytes += fill_from_packed_blob_list(
            &pack,
            supps,
            &mut existing_ranges,
            &mut merged_chunks,
            &mut vma_filled_ranges,
            &mut omitted_all,
            &mut exported_total,
            budget_limit,
        );
    }

    let kdump_dir_str = kdump_source_label.unwrap_or_default();
    merged_chunks.sort_by_key(|(off, _)| *off);
    let missing_gaps: Vec<MissingGapRange> = subtract_file_byte_ranges(
        &orig_missing_ranges,
        &normalize_file_byte_ranges(&vma_filled_ranges),
    )
    .into_iter()
    .map(|r| MissingGapRange {
        file_offset: r.start,
        length: r.end - r.start,
    })
    .collect();

    let mut grouped_runs: Vec<(u64, Vec<u8>)> = Vec::new();
    for (offset, data) in merged_chunks {
        if let Some((start, bytes)) = grouped_runs.last_mut() {
            if *start + bytes.len() as u64 == offset {
                bytes.extend(data);
                continue;
            }
        }
        grouped_runs.push((offset, data));
    }
    fs::create_dir_all(save_to)?;
    anyhow::ensure!(
        !save_to.join("report.json").exists(),
        "Export report already exists; select a new directory"
    );
    let base_name = sanitize_filename(&vfs_path, &file_id);

    let mut runs_out: Vec<ExportedExtentRun> = Vec::new();
    let mut written_files: Vec<String> = Vec::new();
    let mut recovered_bytes = 0u64;

    let single_clean = grouped_runs.len() == 1
        && grouped_runs[0].0 == 0
        && missing_gaps.is_empty()
        && omitted_all.is_empty();

    for (run_start, buf) in &grouped_runs {
        let fname = if single_clean {
            base_name.clone()
        } else {
            format!("{base_name}.off_{run_start:#x}.bin")
        };
        let out_file = save_to.join(&fname);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&out_file)?;
        f.write_all(buf)?;
        f.flush()?;
        let sha = hex::encode(Sha256::digest(buf));
        let run_len = buf.len() as u64;
        recovered_bytes += run_len;
        let out_str = out_file.to_string_lossy().to_string();
        written_files.push(out_str.clone());
        runs_out.push(ExportedExtentRun {
            file_offset: *run_start,
            length: run_len,
            output_path: out_str,
            sha256: sha,
        });
    }

    let overall_sha = if single_clean {
        runs_out.first().map(|r| r.sha256.clone())
    } else {
        None
    };

    let source_status = status;
    let output_limit_reached = !omitted_all.is_empty();
    let status = if output_limit_reached {
        "output_limit"
    } else if single_clean {
        "complete_content"
    } else if recovered_bytes > 0 {
        "partial_content"
    } else if size_bytes == 0 {
        "empty_observed_inode"
    } else {
        "no_content_recovered"
    }
    .to_string();
    let report_path = save_to.join("report.json");
    let report_val = json!({
        "file_id": file_id,
        "path": vfs_path,
        "status": status,
        "source_status": source_status,
        "size_bytes": size_bytes.max(0) as u64,
        "recovered_bytes": recovered_bytes,
        "core_vma_supplement_bytes": core_vma_supplement_bytes,
        "kernel_dump_dir": kdump_dir_str,
        "zero_padded": false,
        "sha256": overall_sha,
        "written_files": written_files,
        "runs": runs_out,
        "missing_gaps": missing_gaps,
        "zero_filled_gaps": [],
        "output_limit_reached": output_limit_reached,
        "available_but_not_exported": omitted_all,
        "read_failures": read_failures,
    });
    fs::write(&report_path, serde_json::to_vec_pretty(&report_val)?)?;

    Ok(SaveFileResult {
        file_id,
        path: vfs_path,
        status,
        kernel_dump_dir: kdump_dir_str,
        output_dir: save_to.to_string_lossy().to_string(),
        written_files,
        runs: runs_out,
        missing_gaps,
        recovered_bytes,
        size_bytes: size_bytes.max(0) as u64,
        sha256: overall_sha,
        report_path: report_path.to_string_lossy().to_string(),
        output_limit_reached,
        available_but_not_exported: omitted_all,
        read_failures,
    })
}

struct ChunkSelection {
    chunks: Vec<(u64, Vec<u8>)>,
    missing: Vec<MissingGapRange>,
    omitted: Vec<MissingGapRange>,
    failures: Vec<RecoveryReadFailure>,
}

fn select_file_chunks(
    extents: &[ExtentRaw],
    size: u64,
    mut budget: u64,
    read: impl Fn(u64, usize) -> std::result::Result<Vec<u8>, String>,
) -> Result<ChunkSelection> {
    let mut result = ChunkSelection {
        chunks: Vec::new(),
        missing: Vec::new(),
        omitted: Vec::new(),
        failures: Vec::new(),
    };
    let mut end = 0;
    for ext in extents {
        anyhow::ensure!(
            ext.file_offset >= end,
            "Overlapping file extents are ambiguous"
        );
        end = ext
            .file_offset
            .checked_add(ext.length)
            .context("Extent offset overflow")?;
        ext.phys_addr
            .checked_add(ext.length)
            .context("Physical extent overflow")?;
        let length = ext.length.min(size.saturating_sub(ext.file_offset));
        let mut consumed = 0;
        while consumed < length {
            let offset = ext.file_offset + consumed;
            let phys = ext.phys_addr + consumed;
            let len = (length - consumed).min(4096 - (phys % 4096));
            match read(phys, len as usize) {
                Ok(data) if data.len() == len as usize => {
                    if len <= budget {
                        budget -= len;
                        result.chunks.push((offset, data));
                    } else {
                        result.omitted.push(MissingGapRange {
                            file_offset: offset,
                            length: len,
                        });
                    }
                }
                value => result.failures.push(RecoveryReadFailure {
                    file_offset: offset,
                    physical_address: phys,
                    length: len,
                    reason: value.err().unwrap_or_else(|| "short_payload_read".into()),
                }),
            }
            consumed += len;
        }
    }
    let mut cursor = 0;
    for (offset, bytes) in &result.chunks {
        if *offset > cursor {
            result.missing.push(MissingGapRange {
                file_offset: cursor,
                length: *offset - cursor,
            });
        }
        cursor = *offset + bytes.len() as u64;
    }
    if cursor < size {
        result.missing.push(MissingGapRange {
            file_offset: cursor,
            length: size - cursor,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_paths_require_file_id_and_report_name_is_reserved() {
        let dir = tempfile::tempdir().unwrap();
        let db = Connection::open(dir.path().join("analysis.db")).unwrap();
        db.execute_batch(crate::writer::SCHEMA_V1).unwrap();
        for id in ["node_a:1", "node_b:2"] {
            db.execute("INSERT INTO kernel_files_dcache(file_id,path,size_bytes,status,detail_file,line_number,byte_offset,byte_length) VALUES (?1,'/report.json',1,'cached','unused.jsonl',1,0,1)", [id]).unwrap();
        }
        let error =
            save_file(dir.path(), "/report.json", &dir.path().join("export"), None).unwrap_err();
        assert!(error.to_string().contains("Multiple files match"));
        assert_ne!(sanitize_filename("/report.json", "node_a:1"), "report.json");
    }
    #[test]
    fn budget_keeps_earlier_chunks_and_later_short_eof_without_padding() {
        let extents = [ExtentRaw {
            file_offset: 0,
            phys_addr: 0,
            length: 12288,
        }];
        let r = select_file_chunks(&extents, 8292, 4196, |_, n| Ok(vec![b'A'; n])).unwrap();
        assert_eq!(
            r.chunks
                .iter()
                .map(|(o, b)| (*o, b.len()))
                .collect::<Vec<_>>(),
            vec![(0, 4096), (8192, 100)]
        );
        assert_eq!(r.omitted[0].file_offset, 4096);
        assert_eq!(
            (r.missing[0].file_offset, r.missing[0].length),
            (4096, 4096)
        );
    }
    #[test]
    fn missing_payload_is_reported_and_other_chunks_survive() {
        let extents = [ExtentRaw {
            file_offset: 0,
            phys_addr: 0,
            length: 12288,
        }];
        let r = select_file_chunks(&extents, 9000, u64::MAX, |p, n| {
            if p == 4096 {
                Err("policy_excluded".into())
            } else {
                Ok(vec![0; n])
            }
        })
        .unwrap();
        assert_eq!(r.failures[0].reason, "policy_excluded");
        assert_eq!(r.chunks.iter().map(|(_, b)| b.len()).sum::<usize>(), 4904);
        assert_eq!(r.missing[0].length, 4096);
    }
    #[test]
    fn overlapping_or_overflowing_extents_are_rejected() {
        let extents = [
            ExtentRaw {
                file_offset: 0,
                phys_addr: 0,
                length: 4096,
            },
            ExtentRaw {
                file_offset: 1,
                phys_addr: 4096,
                length: 4096,
            },
        ];
        assert!(select_file_chunks(&extents, 8192, u64::MAX, |_, n| Ok(vec![0; n])).is_err());
        assert!(select_file_chunks(
            &[ExtentRaw {
                file_offset: u64::MAX,
                phys_addr: 0,
                length: 2
            }],
            8192,
            0,
            |_, _| unreachable!()
        )
        .is_err());
    }
}
