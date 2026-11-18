//! `read-memory` subcommand: direct virtual/physical reads from LiME kernel dumps and ELF Core files.

use anyhow::{Context, Result};
use chrono::Utc;
use rrudrok_core::capture::DumpCase;
use rrudrok_core::elf_core::ElfCore;
use rrudrok_core::elf_image::safe_text;
use rrudrok_core::paging::PageTable;
use rusqlite::{params, Connection, OpenFlags};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ReadMemoryArgs {
    pub out_dir: Option<PathBuf>,
    pub node: Option<String>,
    pub input_id: Option<String>,
    pub space: String,
    pub address: String,
    pub size: usize,
    pub pgd: Option<String>,
    pub pid: Option<i64>,
    pub target_id: Option<String>,
    pub kernel_dump: Option<PathBuf>,
    pub core_file: Option<PathBuf>,
    pub save: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadMemoryResult {
    pub space: String,
    pub address: String,
    pub requested_size: usize,
    pub bytes_read: usize,
    pub source_kind: String,
    pub source_path: String,
    pub input_id: Option<String>,
    pub pgd: Option<String>,
    pub sha256: String,
    pub hex: String,
    pub text_preview: String,
    pub hexdump_lines: Vec<String>,
    pub saved_artifact: Option<String>,
}

pub fn parse_u64_addr(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).with_context(|| format!("Invalid hex address '{raw}'"))
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse::<u64>()
            .with_context(|| format!("Invalid decimal address '{raw}'"))
    } else {
        u64::from_str_radix(s, 16).with_context(|| format!("Invalid address '{raw}'"))
    }
}

fn format_hexdump(base_addr: u64, data: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let off_addr = base_addr.wrapping_add((i * 16) as u64);
        let mut hex_col = String::with_capacity(48);
        let mut ascii_col = String::with_capacity(16);
        for (j, &b) in chunk.iter().enumerate() {
            if j == 8 {
                hex_col.push(' ');
            }
            hex_col.push_str(&format!("{b:02x} "));
            if (0x20..=0x7e).contains(&b) {
                ascii_col.push(b as char);
            } else {
                ascii_col.push('.');
            }
        }
        lines.push(format!("{off_addr:016x}  {hex_col:<49} |{ascii_col}|"));
    }
    lines
}

fn read_from_elf_core(core_path: &Path, addr: u64, size: usize) -> Result<Vec<u8>> {
    let core = ElfCore::open(core_path)?;
    // Find overlapping LOAD segment(s)
    let mut out = Vec::new();
    let mut cur = addr;
    let end = addr.saturating_add(size as u64);
    let mut f = File::open(core_path)?;
    while cur < end {
        let seg = core
            .segments
            .iter()
            .find(|s| cur >= s.p_vaddr && cur < s.p_vaddr.saturating_add(s.p_filesz));
        let Some(seg) = seg else {
            break;
        };
        let seg_off = cur - seg.p_vaddr;
        let avail = (seg.p_filesz - seg_off).min(end - cur) as usize;
        if avail == 0 {
            break;
        }
        f.seek(SeekFrom::Start(seg.p_offset + seg_off))?;
        let mut chunk = vec![0u8; avail];
        f.read_exact(&mut chunk)?;
        out.extend_from_slice(&chunk);
        cur += avail as u64;
    }
    anyhow::ensure!(
        !out.is_empty(),
        "Virtual address {addr:#x} is not mapped in ELF core {}",
        core_path.display()
    );
    Ok(out)
}

fn resolve_from_db(
    args: &ReadMemoryArgs,
) -> Result<(String, PathBuf, Option<String>, Option<u64>)> {
    let base_out_dir = args
        .out_dir
        .as_ref()
        .context("--out is required unless --kernel-dump or --core-file is provided")?;
    let mut active_out_dir = base_out_dir.clone();
    let mut conn = Connection::open_with_flags(
        active_out_dir.join("analysis.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;

    // Cluster bundles delegate inputs/processes into `sub_output_dir` per node.
    let mut sub_nodes: Vec<(String, String, String)> = Vec::new();
    if let Ok(mut s) = conn.prepare(
        "SELECT node_id, node_name, sub_output_dir FROM capture_nodes
         WHERE sub_output_dir IS NOT NULL AND sub_output_dir != ''",
    ) {
        if let Ok(mut rows) = s.query([]) {
            while let Ok(Some(r)) = rows.next() {
                if let (Ok(nid), Ok(nn), Ok(sub)) = (
                    r.get::<_, String>(0),
                    r.get::<_, String>(1),
                    r.get::<_, String>(2),
                ) {
                    sub_nodes.push((nid, nn, sub));
                }
            }
        }
    }
    if !sub_nodes.is_empty() {
        let prefix_hint = args
            .target_id
            .as_deref()
            .and_then(|t| t.split_once(':').map(|(p, _)| p))
            .or_else(|| {
                args.input_id
                    .as_deref()
                    .and_then(|t| t.split_once(':').map(|(p, _)| p))
            })
            .filter(|p| !p.chars().all(|c| c.is_ascii_digit()));
        let chosen = if let Some(ref want) = args.node {
            sub_nodes
                .iter()
                .find(|(nid, nn, _)| {
                    nid.eq_ignore_ascii_case(want) || nn.eq_ignore_ascii_case(want)
                })
                .cloned()
                .with_context(|| {
                    format!(
                        "Node '{}' not found in cluster {}",
                        want,
                        base_out_dir.display()
                    )
                })?
        } else if let Some(pref) = prefix_hint {
            sub_nodes
                .iter()
                .find(|(nid, nn, _)| {
                    nid.eq_ignore_ascii_case(pref) || nn.eq_ignore_ascii_case(pref)
                })
                .cloned()
                .with_context(|| {
                    format!(
                        "Node prefix '{pref}' not found in cluster {}",
                        base_out_dir.display()
                    )
                })?
        } else if sub_nodes.len() == 1 {
            sub_nodes[0].clone()
        } else {
            anyhow::bail!(
                "Cluster output has {} nodes; pass --node <NODE> or a node-qualified --target-id/--input-id",
                sub_nodes.len()
            );
        };
        active_out_dir = base_out_dir.join(&chosen.2);
        conn = Connection::open_with_flags(
            active_out_dir.join("analysis.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
    }
    let out_dir = &active_out_dir;
    let db_path = out_dir.join("analysis.db");

    // 1. Explicit input_id
    if let Some(ref iid) = args.input_id {
        if let Ok((kind, fpath)) = conn.query_row(
            "SELECT input_kind, file_path FROM inputs WHERE input_id = ?1 OR input_id LIKE '%:' || ?1 LIMIT 1",
            params![iid],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        ) {
            let pgd = if let Some(ref p) = args.pgd {
                Some(parse_u64_addr(p)?)
            } else if let Some(pid) = args.pid {
                lookup_process_pgd(&conn, out_dir, pid)
            } else {
                lookup_root_pgd(&conn, out_dir)
            };
            return Ok((kind, PathBuf::from(fpath), Some(iid.clone()), pgd));
        }
        anyhow::bail!("Input ID '{iid}' not found in {}", db_path.display());
    }

    // 2. Explicit --target-id
    if let Some(ref tid) = args.target_id {
        if let Ok((ciid, ikind, cpath)) = conn.query_row(
            "SELECT i.input_id, i.input_kind, i.file_path
             FROM processes p
             JOIN inputs i ON i.input_id = p.core_input_id OR i.input_id LIKE '%:' || p.core_input_id
             WHERE p.target_id = ?1 OR p.target_id LIKE '%:' || ?1 LIMIT 1",
            params![tid],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        ) {
            if matches!(ikind.as_str(), "poddump_core" | "daemon_core" | "elf_core") {
                return Ok((ikind, PathBuf::from(cpath), Some(ciid), None));
            }
            let pid_opt = conn
                .query_row(
                    "SELECT host_pid FROM processes WHERE target_id = ?1 OR target_id LIKE '%:' || ?1 LIMIT 1",
                    params![tid],
                    |r| r.get::<_, i64>(0),
                )
                .ok()
                .or(args.pid);
            let pgd = if let Some(ref p) = args.pgd {
                Some(parse_u64_addr(p)?)
            } else if let Some(pid) = pid_opt {
                lookup_process_pgd(&conn, out_dir, pid).or_else(|| lookup_root_pgd(&conn, out_dir))
            } else {
                lookup_root_pgd(&conn, out_dir)
            };
            return Ok((ikind, PathBuf::from(cpath), Some(ciid), pgd));
        }
    }

    // 3. Explicit --pid
    if let Some(pid) = args.pid {
        if args.space == "virtual" {
            if let Ok((Some(ciid), Some(ikind), Some(cpath))) = conn.query_row(
                "SELECT i.input_id, i.input_kind, i.file_path
                 FROM processes p
                 JOIN inputs i ON i.input_id = p.core_input_id OR i.input_id LIKE '%:' || p.core_input_id
                 WHERE p.host_pid = ?1 LIMIT 1",
                params![pid],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                },
            ) {
                if matches!(ikind.as_str(), "poddump_core" | "daemon_core" | "elf_core") {
                    return Ok((ikind, PathBuf::from(cpath), Some(ciid), None));
                }
                let pgd = if let Some(ref p) = args.pgd {
                    Some(parse_u64_addr(p)?)
                } else {
                    lookup_process_pgd(&conn, out_dir, pid)
                        .or_else(|| lookup_root_pgd(&conn, out_dir))
                };
                return Ok((ikind, PathBuf::from(cpath), Some(ciid), pgd));
            }
        }
    }

    // 4. Default to primary kernel LiME
    let (iid, kind, fpath): (String, String, String) = conn.query_row(
        "SELECT input_id, input_kind, file_path FROM inputs WHERE input_kind = 'kernel_lime' ORDER BY input_id LIMIT 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let pgd = if let Some(ref p) = args.pgd {
        Some(parse_u64_addr(p)?)
    } else if let Some(pid) = args.pid {
        lookup_process_pgd(&conn, out_dir, pid).or_else(|| lookup_root_pgd(&conn, out_dir))
    } else {
        lookup_root_pgd(&conn, out_dir)
    };
    Ok((kind, PathBuf::from(fpath), Some(iid), pgd))
}

fn lookup_root_pgd(conn: &Connection, out_dir: &Path) -> Option<u64> {
    if let Ok(tj) = conn.query_row(
        "SELECT translation_json FROM analysis_runs LIMIT 1",
        [],
        |r| r.get::<_, String>(0),
    ) {
        if let Ok(v) = serde_json::from_str::<Value>(&tj) {
            if let Some(s) = v.get("root_pgt_physical").and_then(|x| x.as_str()) {
                if let Ok(a) = parse_u64_addr(s) {
                    return Some(a);
                }
            }
        }
    }
    let tp = out_dir.join("details/translation.json");
    if tp.exists() {
        if let Ok(bytes) = fs::read(tp) {
            if let Ok(v) = serde_json::from_slice::<Value>(&bytes) {
                if let Some(s) = v.get("root_pgt_physical").and_then(|x| x.as_str()) {
                    if let Ok(a) = parse_u64_addr(s) {
                        return Some(a);
                    }
                }
            }
        }
    }
    None
}

fn lookup_process_pgd(conn: &Connection, out_dir: &Path, pid: i64) -> Option<u64> {
    let pkey: String = conn
        .query_row(
            "SELECT process_key FROM processes WHERE host_pid = ?1 LIMIT 1",
            params![pid],
            |r| r.get(0),
        )
        .ok()?;
    let rid = format!("kernel:proc:{pkey}:identity");
    let (path, off, len): (String, i64, i64) = conn
        .query_row(
            "SELECT path, byte_offset, byte_length FROM record_refs WHERE record_id = ?1 LIMIT 1",
            params![rid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()?;
    let mut f = File::open(out_dir.join(path)).ok()?;
    f.seek(SeekFrom::Start(off as u64)).ok()?;
    let mut buf = vec![0u8; len as usize];
    f.read_exact(&mut buf).ok()?;
    let v: Value = serde_json::from_slice(&buf).ok()?;
    v.get("mm_pgd_phys")
        .and_then(|x| x.as_str())
        .and_then(|s| parse_u64_addr(s).ok())
}

pub fn execute_read_memory(args: &ReadMemoryArgs) -> Result<ReadMemoryResult> {
    let addr = parse_u64_addr(&args.address)?;
    anyhow::ensure!(args.size > 0, "--size must be greater than 0");
    let space = args.space.to_ascii_lowercase();
    anyhow::ensure!(
        space == "physical" || space == "virtual",
        "--space must be 'physical' or 'virtual'"
    );

    let (source_kind, source_path, resolved_input_id, pgd_opt) =
        if let Some(ref cf) = args.core_file {
            ("poddump_core".to_string(), cf.clone(), None, None)
        } else if let Some(ref kd) = args.kernel_dump {
            let pgd = args.pgd.as_deref().map(parse_u64_addr).transpose()?;
            ("kernel_lime".to_string(), kd.clone(), None, pgd)
        } else {
            resolve_from_db(args)?
        };

    let bytes = if matches!(
        source_kind.as_str(),
        "poddump_core" | "daemon_core" | "elf_core"
    ) {
        anyhow::ensure!(
            space == "virtual",
            "ELF core reads only support --space virtual"
        );
        read_from_elf_core(&source_path, addr, args.size)?
    } else {
        let dump_dir = if source_path.is_dir() {
            source_path.clone()
        } else if source_path
            .parent()
            .is_some_and(|p| p.join("manifest.json").is_file())
        {
            source_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        } else {
            source_path.clone()
        };
        let case = Arc::new(DumpCase::open(&dump_dir, false)?);
        if space == "physical" {
            case.read_physical(addr, args.size)?
        } else {
            let pgd = pgd_opt.context(
                "Virtual read from kernel LiME requires --pgd <ADDR> or a resolved process/root PGD",
            )?;
            let pt = PageTable::new(case, pgd);
            pt.read(addr, args.size)?
        }
    };

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let hex_str = hex::encode(&bytes);
    let preview = safe_text(&String::from_utf8_lossy(&bytes));
    let hexdump_lines = format_hexdump(addr, &bytes);

    let mut saved_artifact = None;
    if args.save {
        if let Some(ref out_dir) = args.out_dir {
            let mdir = out_dir.join("details/memory_reads");
            if fs::create_dir_all(&mdir).is_ok() {
                let ts = Utc::now().format("%Y%m%dT%H%M%S_%3fZ");
                let ap = mdir.join(format!("read_{ts}_{addr:x}.json"));
                let payload = json!({
                    "space": space,
                    "address": format!("{addr:#x}"),
                    "requested_size": args.size,
                    "bytes_read": bytes.len(),
                    "source_kind": source_kind,
                    "source_path": source_path.to_string_lossy(),
                    "input_id": resolved_input_id,
                    "pgd": pgd_opt.map(|p| format!("{p:#x}")),
                    "sha256": sha256,
                    "hex": hex_str,
                    "text_preview": preview,
                });
                if let Ok(b) = serde_json::to_vec_pretty(&payload) {
                    if fs::write(&ap, b).is_ok() {
                        saved_artifact = Some(ap.to_string_lossy().to_string());
                    }
                }
            }
        }
    }

    Ok(ReadMemoryResult {
        space,
        address: format!("{addr:#x}"),
        requested_size: args.size,
        bytes_read: bytes.len(),
        source_kind,
        source_path: source_path.to_string_lossy().to_string(),
        input_id: resolved_input_id,
        pgd: pgd_opt.map(|p| format!("{p:#x}")),
        sha256,
        hex: hex_str,
        text_preview: preview,
        hexdump_lines,
        saved_artifact,
    })
}
