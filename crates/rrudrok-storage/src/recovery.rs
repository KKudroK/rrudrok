//! Recover cached page-cache files from LiME physical memory via recorded dcache extents.

use anyhow::{Context, Result};
use rrudrok_core::capture::DumpCase;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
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
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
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
    if let (Some(off), Some(len)) = (byte_offset, byte_length) {
        if off >= 0 && len > 0 {
            f.seek(SeekFrom::Start(off as u64))?;
            let mut buf = vec![0u8; len as usize];
            f.read_exact(&mut buf)?;
            if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
                return Ok(v);
            }
        }
    }
    if let Some(ln) = line_number {
        if ln > 0 {
            f.seek(SeekFrom::Start(0))?;
            let reader = BufReader::new(&mut f);
            for (idx, line) in reader.lines().enumerate() {
                let line = line?;
                if (idx + 1) as i64 == ln {
                    return Ok(serde_json::from_str(&line)?);
                }
            }
        }
    }
    f.seek(SeekFrom::Start(0))?;
    let reader = BufReader::new(f);
    let bare_id = target_file_id
        .rsplit_once(':')
        .map(|(_, b)| b)
        .unwrap_or(target_file_id);
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            if let Some(fid) = v.get("file_id").and_then(|x| x.as_str()) {
                if fid == target_file_id || fid == bare_id {
                    return Ok(v);
                }
            }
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
             WHERE file_id = ?1 OR path = ?1 OR file_id LIKE '%:' || ?1
             ORDER BY file_id LIMIT 10",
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
        if let Some(pos) = matches
            .iter()
            .position(|m| m.0 == file_id_or_path || m.1 == file_id_or_path)
        {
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
    let record = read_jsonl_record(&pack_path, byte_offset, byte_length, line_number, &file_id)?;

    let mut extents: Vec<ExtentRaw> = Vec::new();
    if let Some(arr) = record.get("extents").and_then(|x| x.as_array()) {
        for item in arr {
            let foff = item
                .get("file_offset")
                .and_then(parse_u64_json)
                .unwrap_or(0);
            let phys = item
                .get("phys_u64")
                .and_then(parse_u64_json)
                .or_else(|| item.get("phys_addr").and_then(parse_u64_json))
                .or_else(|| item.get("physical_address").and_then(parse_u64_json))
                .unwrap_or(0);
            let len = item.get("length").and_then(parse_u64_json).unwrap_or(0);
            if len > 0 && phys > 0 {
                extents.push(ExtentRaw {
                    file_offset: foff,
                    phys_addr: phys,
                    length: len,
                });
            }
        }
    }
    extents.sort_by_key(|e| e.file_offset);

    let kdump_dir = resolve_kernel_dump_dir(&conn, out_dir, &file_id, kernel_dump_override)?;
    let case = DumpCase::open(&kdump_dir, false)?;

    // Group contiguous file_offset extents into contiguous runs without zero-padding missing ranges.
    let mut grouped_runs: Vec<Vec<ExtentRaw>> = Vec::new();
    for ext in extents {
        let is_contiguous = grouped_runs
            .last()
            .and_then(|run| run.last())
            .map(|prev| prev.file_offset + prev.length == ext.file_offset)
            .unwrap_or(false);
        if is_contiguous {
            grouped_runs.last_mut().unwrap().push(ext);
        } else {
            grouped_runs.push(vec![ext]);
        }
    }

    anyhow::ensure!(
        !grouped_runs.is_empty(),
        "File '{}' (id={}) has no captured physical pages in LiME dump (status={})",
        vfs_path,
        file_id,
        status
    );

    fs::create_dir_all(save_to)?;
    let base_name = sanitize_filename(&vfs_path, &file_id);

    let mut missing_gaps: Vec<MissingGapRange> = Vec::new();
    let mut cursor = 0u64;
    for run in &grouped_runs {
        let run_start = run.first().map(|e| e.file_offset).unwrap_or(0);
        if run_start > cursor {
            missing_gaps.push(MissingGapRange {
                file_offset: cursor,
                length: run_start - cursor,
            });
        }
        let run_end = run
            .last()
            .map(|e| e.file_offset + e.length)
            .unwrap_or(run_start);
        cursor = cursor.max(run_end);
    }
    if (size_bytes as u64) > cursor {
        missing_gaps.push(MissingGapRange {
            file_offset: cursor,
            length: (size_bytes as u64) - cursor,
        });
    }

    let mut runs_out: Vec<ExportedExtentRun> = Vec::new();
    let mut written_files: Vec<String> = Vec::new();
    let mut recovered_bytes = 0u64;

    let single_clean =
        grouped_runs.len() == 1 && grouped_runs[0].first().map(|e| e.file_offset).unwrap_or(1) == 0;

    for run in &grouped_runs {
        let run_start = run[0].file_offset;
        let fname = if single_clean {
            base_name.clone()
        } else {
            format!("{base_name}.off_{run_start:#x}.bin")
        };
        let mut buf: Vec<u8> = Vec::new();
        for ext in run {
            let bytes = case.read_physical(ext.phys_addr, ext.length as usize)?;
            if !bytes.is_empty() {
                buf.extend_from_slice(&bytes);
            }
        }
        let out_file = save_to.join(&fname);
        let mut f = File::create(&out_file)?;
        f.write_all(&buf)?;
        f.flush()?;
        let sha = hex::encode(Sha256::digest(&buf));
        let run_len = buf.len() as u64;
        recovered_bytes += run_len;
        let out_str = out_file.to_string_lossy().to_string();
        written_files.push(out_str.clone());
        runs_out.push(ExportedExtentRun {
            file_offset: run_start,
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

    let report_path = save_to.join("report.json");
    let report_val = json!({
        "file_id": file_id,
        "path": vfs_path,
        "status": status,
        "size_bytes": size_bytes.max(0) as u64,
        "recovered_bytes": recovered_bytes,
        "kernel_dump_dir": kdump_dir.to_string_lossy(),
        "zero_padded": false,
        "sha256": overall_sha,
        "written_files": written_files,
        "runs": runs_out,
        "missing_gaps": missing_gaps,
        "zero_filled_gaps": missing_gaps,
    });
    fs::write(&report_path, serde_json::to_vec_pretty(&report_val)?)?;

    Ok(SaveFileResult {
        file_id,
        path: vfs_path,
        status,
        kernel_dump_dir: kdump_dir.to_string_lossy().to_string(),
        output_dir: save_to.to_string_lossy().to_string(),
        written_files,
        runs: runs_out,
        missing_gaps,
        recovered_bytes,
        size_bytes: size_bytes.max(0) as u64,
        sha256: overall_sha,
        report_path: report_path.to_string_lossy().to_string(),
    })
}
