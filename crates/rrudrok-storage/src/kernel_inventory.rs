//! Per-node physical payload inventory and ISF-described fields reachable from observed objects.
use anyhow::{ensure, Context, Result};
use rrudrok_core::{
    capture::{DumpCase, RangeStatus},
    isf::{Isf, IsfField},
    linux::LinuxKernel,
};
use rusqlite::{params, Connection};
use std::collections::BTreeSet;

#[cfg_attr(not(test), allow(dead_code))]
const CHUNK: u64 = 256 * 1024;
#[cfg_attr(not(test), allow(dead_code))]
const LIME: &str = "lime:primary";

pub(crate) fn readable_prefix(case: &DumpCase, address: u64, length: usize) -> Option<&[u8]> {
    if let Some(bytes) = case.slice_physical(address, length) {
        return Some(bytes);
    }
    // A truncated range can still contain the beginning of the requested bytes.
    let mut lo = 0;
    let mut hi = length;
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if case.slice_physical(address, mid).is_some() {
            lo = mid
        } else {
            hi = mid
        }
    }
    (lo > 0).then(|| case.slice_physical(address, lo)).flatten()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn save_physical(db: &Connection, case: &DumpCase) -> Result<()> {
    db.execute(
        "INSERT INTO memory_sources VALUES(?,'physical',NULL,'complete',?)",
        params![LIME, "Inventory of declared LiME ranges; addresses outside the recorded ranges have no evidence."],
    )?;
    let mut region = db.prepare_cached("INSERT INTO memory_regions VALUES(?,?,?,?,?,?,NULL,?)")?;
    let mut extent = db.prepare_cached("INSERT INTO memory_extents VALUES(?,?,?,?,?,?,?)")?;
    let mut partial = false;
    for (i, r) in case.ranges.iter().enumerate() {
        let len = r
            .end
            .checked_sub(r.start)
            .context("Invalid physical range")?;
        ensure!(len > 0, "Empty LiME range at {:#x}", r.start);
        let selected = r.status == RangeStatus::Selected;
        region.execute(params![
            LIME,
            i,
            format!("{:016x}", r.start),
            len,
            r.payload_offset,
            selected.then_some(len),
            format!("lime_{}", r.status.as_str())
        ])?;
        if !selected {
            let status = if r.status == RangeStatus::OutsideRecordedRam {
                "unavailable"
            } else {
                r.status.as_str()
            };
            extent.execute(params![LIME, i, 0, len, status, None::<u64>, None::<&[u8]>])?;
            continue;
        }
        let mut pos = 0;
        while pos < len {
            let addr = r.start + pos;
            let mut n = (len - pos).min(CHUNK) as usize;
            let source_offset = r.payload_offset.and_then(|o| o.checked_add(pos));
            let bytes = readable_prefix(case, addr, n);
            let (status, data) = match (bytes, source_offset) {
                (Some(b), Some(_)) if b.iter().all(|&v| v == 0) => {
                    n = b.len();
                    ("zero", None)
                }
                (Some(b), Some(_)) => {
                    n = b.len();
                    ("stored", Some(b))
                }
                _ => {
                    partial = true;
                    n = n.min(4096 - (addr % 4096) as usize);
                    ("read_error", None)
                }
            };
            extent.execute(params![LIME, i, pos, n, status, source_offset, data])?;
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
            ("partial", "Legacy observations preserve the retained physical spans but do not supply the original range ledger")
        };
        db.execute(
            "UPDATE memory_sources SET inventory_status=?,detail=? WHERE input_id=?",
            params![status, reason, LIME],
        )?;
    }
    Ok(())
}

// Only follow named links with a matching pointer declaration in this input's ISF.
// A pointer to another type, an untyped integer, or a union alias is never used as a root.
const LINKS: &[(&str, &str, &str)] = &[
    ("task_struct", "cred", "cred"),
    ("task_struct", "real_cred", "cred"),
    ("task_struct", "mm", "mm_struct"),
    ("task_struct", "active_mm", "mm_struct"),
    ("task_struct", "files", "files_struct"),
    ("task_struct", "fs", "fs_struct"),
    ("task_struct", "nsproxy", "nsproxy"),
    ("files_struct", "fdt", "fdtable"),
    ("sock", "sk_filter", "sk_filter"),
    ("sk_filter", "prog", "bpf_prog"),
    ("bpf_prog", "aux", "bpf_prog_aux"),
    ("bpf_prog", "orig_prog", "sock_fprog_kern"),
];

const PRIVATE_FILES: &[(&str, &str)] = &[
    ("pipefifo_fops", "pipe_inode_info"),
    ("eventfd_fops", "eventfd_ctx"),
    ("eventpoll_fops", "eventpoll"),
];

fn private_file_type(
    kernel: &LinuxKernel,
    operations: u64,
) -> Option<(&'static str, &'static str)> {
    let mut matches = PRIVATE_FILES.iter().copied().filter(|(sym, _)| {
        kernel.isf.symbol_addr(sym).is_some_and(|v| v != 0)
            && kernel.symbol_va(sym) == Some(operations)
    });
    let found = matches.next()?;
    matches.next().is_none().then_some(found)
}

#[derive(Clone, Debug)]
struct Fragment {
    offset: u64,
    physical: u64,
    file: u64,
    length: u64,
}

fn fragments(kernel: &LinuxKernel, address: u64, size: u64) -> Result<Vec<Fragment>> {
    address
        .checked_add(size)
        .context("Kernel object address overflow")?;
    let mut pieces = Vec::new();
    let mut offset = 0;
    while offset < size {
        let va = address + offset;
        let mut length = (size - offset).min(4096 - va % 4096);
        if let Ok(pa) = kernel.layer.translate(va) {
            let next = kernel.case.ranges.partition_point(|r| r.end <= pa);
            if let Some(r) = kernel.case.ranges.get(next) {
                if r.start > pa {
                    length = length.min(r.start - pa);
                } else {
                    length = length.min(r.end - pa);
                    if let Some(file) = r
                        .payload_offset
                        .filter(|_| r.status == RangeStatus::Selected)
                    {
                        let Some(bytes) = readable_prefix(&kernel.case, pa, length as usize) else {
                            offset += length;
                            continue;
                        };
                        length = bytes.len() as u64;
                        pieces.push(Fragment {
                            offset,
                            physical: pa,
                            file: file
                                .checked_add(pa - r.start)
                                .context("LiME offset overflow")?,
                            length,
                        });
                    }
                }
            }
        }
        offset += length;
    }
    Ok(pieces)
}

fn width_bits(isf: &Isf, field: &IsfField, placement: u64) -> Option<(u64, u64)> {
    let ty = &field.type_info;
    let start = placement.checked_mul(8)?;
    if ty["kind"] == "bitfield" {
        return Some((
            start.checked_add(ty["bit_position"].as_u64()?)?,
            ty["bit_length"].as_u64()?,
        ));
    }
    let bytes = if ty["kind"] == "array" {
        ty["count"]
            .as_u64()?
            .checked_mul(isf.value_type_size(&ty["subtype"])?)?
    } else {
        isf.value_type_size(ty)?
    };
    Some((start, bytes.checked_mul(8)?))
}

struct FieldRead<'a> {
    status: &'static str,
    address: Option<String>,
    bit_offset: Option<u64>,
    bit_width: Option<u64>,
    kind: Option<&'a str>,
    value: Option<String>,
    bytes: Option<Vec<u8>>,
    target_type: Option<&'a str>,
    target_address: Option<u64>,
    detail: Option<&'static str>,
    spans: Vec<Fragment>,
}

impl FieldRead<'_> {
    fn missing(status: &'static str, detail: &'static str) -> Self {
        Self {
            status,
            address: None,
            bit_offset: None,
            bit_width: None,
            kind: None,
            value: None,
            bytes: None,
            target_type: None,
            target_address: None,
            detail: Some(detail),
            spans: Vec::new(),
        }
    }
}

fn read_field<'a>(
    kernel: &'a LinuxKernel,
    field: &'a IsfField,
    placement: u64,
    address: u64,
    object_size: u64,
    parts: &[Fragment],
) -> Result<FieldRead<'a>> {
    let Some((start, bits)) = width_bits(&kernel.isf, field, placement) else {
        return Ok(FieldRead::missing(
            "unsupported_layout",
            "No fixed field width in this ISF",
        ));
    };
    let Some(end) = start
        .checked_add(bits)
        .filter(|end| *end <= object_size.saturating_mul(8) && bits != 0)
    else {
        return Ok(FieldRead::missing(
            "unsupported_layout",
            "Variable-size field or field outside the declared object",
        ));
    };
    let first = start / 8;
    let last = end.div_ceil(8);
    let n = last - first;
    let desc = &field.type_info;
    let kind = desc["kind"].as_str().unwrap_or("unknown");
    let mut r = FieldRead {
        status: "observed",
        address: Some(format!("{:016x}", address + first)),
        bit_offset: Some(start),
        bit_width: Some(bits),
        kind: Some(kind),
        target_type: if kind == "pointer" {
            desc["subtype"]["name"].as_str()
        } else {
            None
        },
        ..FieldRead::missing("observed", "")
    };
    r.detail = None;
    let mut recovered = 0;
    let mut raw = Vec::new();
    for span in parts
        .iter()
        .skip_while(|s| s.offset + s.length <= first)
        .take_while(|s| s.offset < last)
    {
        let lo = first.max(span.offset);
        let hi = last.min(span.offset + span.length);
        let delta = lo - span.offset;
        let physical = span.physical + delta;
        let length = hi - lo;
        if n <= 32 {
            raw.extend_from_slice(
                kernel
                    .case
                    .slice_physical(physical, length as usize)
                    .context("Indexed LiME bytes unavailable")?,
            );
        }
        r.spans.push(Fragment {
            offset: lo - first,
            physical,
            file: span.file + delta,
            length,
        });
        recovered += length;
    }
    if recovered != n {
        r.status = if recovered == 0 {
            "unreadable"
        } else {
            "partial"
        };
        r.detail = Some("Some virtual bytes could not be translated or recovered from the capture");
        return Ok(r);
    }
    if n <= 32 {
        if bits <= 64 && matches!(kind, "pointer" | "base" | "enum" | "bitfield") {
            let word = raw
                .iter()
                .enumerate()
                .fold(0u128, |v, (i, &b)| v | u128::from(b) << (8 * i));
            let value = ((word >> (start % 8)) & ((1u128 << bits) - 1)) as u64;
            if kind == "pointer" {
                r.target_address = Some(value);
                r.value = Some(format!("0x{value:x}"));
            } else {
                // Scalar type may represent a float, bool, or enum with unspecified signedness.
                // Only expose a numeric interpretation when its representation is known.
                let base = desc["name"]
                    .as_str()
                    .and_then(|s| kernel.isf.base_types.get(s));
                r.value = match (kind, base) {
                    ("base", Some(b)) if b.kind == "int" && b.signed => {
                        Some((((value << (64 - bits)) as i64) >> (64 - bits)).to_string())
                    }
                    ("base", Some(b)) if matches!(b.kind.as_str(), "int" | "char" | "bool") => {
                        Some(value.to_string())
                    }
                    ("enum" | "bitfield", _) => Some(value.to_string()),
                    _ => None,
                };
            }
        }
        r.bytes = Some(raw);
    }
    Ok(r)
}

pub(crate) fn save_report_fields(
    db: &Connection,
    report: &rrudrok_kernel::KernelAnalysisReport,
) -> Result<()> {
    let mut roots = BTreeSet::new();
    let mut rejected = std::collections::BTreeMap::new();
    let mut add = |ty: &'static str, value: &str| -> Result<()> {
        match u64::from_str_radix(value.trim_start_matches("0x"), 16) {
            Ok(address) if rrudrok_kernel::processes::is_kvaddr(address) => {
                roots.insert((ty, address));
            }
            Ok(0) => {}
            _ => {
                *rejected.entry(ty).or_insert(0usize) += 1;
            }
        }
        Ok(())
    };
    for p in &report.processes {
        add("task_struct", &p.task_address)?;
    }
    for s in &report.network.sockets {
        add("sock", &s.sock_address)?;
    }
    for f in &report.fds {
        add("file", &f.file_address)?;
        if let Some(a) = &f.inode_address {
            add("inode", a)?;
        }
        if let Some(a) = &f.superblock_address {
            add("super_block", a)?;
        }
        if let Some(a) = &f.mapping_address {
            add("address_space", a)?;
        }
    }
    for v in &report.vmas {
        add("vm_area_struct", &v.vma_address)?;
    }
    for t in &report.tty_buffers {
        add("tty_struct", &t.tty_address)?;
    }
    for n in &report.network.arp_neighbors {
        add("neighbour", &n.neighbour_address)?;
    }
    for c in &report.network.conntrack {
        add("nf_conn", &c.ct_address)?;
    }
    for s in &report.network.timewait_sockets {
        add("inet_timewait_sock", &s.sk_address)?;
    }
    for p in &report.network.socket_payloads {
        add("sk_buff", &p.skb_address)?;
    }
    for (ty, n) in rejected {
        db.execute("INSERT INTO diagnostics(engine_name,severity,code,message) VALUES('kernel_inventory','warning','invalid_root_address',?)",
            [format!("{n} {ty} observations had no usable kernel address")])?;
    }
    save_fields(db, &report.kernel, roots)
}

fn save_fields(
    db: &Connection,
    kernel: &LinuxKernel,
    mut pending: BTreeSet<(&'static str, u64)>,
) -> Result<()> {
    for (ty, sql) in [
        (
            "sock",
            "SELECT DISTINCT socket_addr FROM socket_obs WHERE socket_addr IS NOT NULL",
        ),
        (
            "task_struct",
            "SELECT DISTINCT task_addr FROM task_obs WHERE task_addr IS NOT NULL",
        ),
    ] {
        let mut stmt = db.prepare(sql)?;
        for addr in stmt.query_map([], |r| r.get::<_, [u8; 8]>(0))? {
            let addr = u64::from_be_bytes(addr?);
            if rrudrok_kernel::processes::is_kvaddr(addr) {
                pending.insert((ty, addr));
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut put =
        db.prepare_cached("INSERT INTO kernel_field_reads VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut provenance =
        db.prepare_cached("INSERT INTO kernel_field_spans VALUES(?,?,?,?,?,?,?)")?;
    while let Some((name, address)) = pending.pop_first() {
        if !seen.insert((name, address)) {
            continue;
        }
        let ty = kernel.isf.user_types.get(name);
        let mut fields: BTreeSet<&str> = LINKS
            .iter()
            .filter(|&&(src, _, _)| src == name)
            .map(|&(_, f, _)| f)
            .collect();
        if !matches!(name, "task_struct" | "sock") {
            if let Some(t) = ty {
                fields.extend(t.fields.keys().map(String::as_str))
            }
        }
        if name == "cred" {
            fields.extend([
                "uid.val",
                "gid.val",
                "suid.val",
                "sgid.val",
                "euid.val",
                "egid.val",
                "fsuid.val",
                "fsgid.val",
            ]);
        }
        // Keep a useful diagnostic for an omitted target layout even if it has no named links.
        if fields.is_empty() {
            fields.insert("$layout");
        }
        let size = ty.map_or(0, |t| t.size);
        let usable = size <= 16 * 1024 * 1024 && address.checked_add(size).is_some();
        let parts = if usable {
            fragments(kernel, address, size)?
        } else {
            Vec::new()
        };
        let owner = format!("{address:016x}");
        let mut private_type = None;
        let mut orig_prog_len: Option<u64> = None;
        let mut orig_prog_filter_va: Option<u64> = None;
        for member in fields {
            let resolved = kernel.isf.nested_field(name, member);
            let field = resolved.map(|(_, f)| f);
            let mut r = match resolved {
                None => FieldRead::missing(
                    "layout_missing",
                    "Type or member is absent from this input's ISF",
                ),
                Some(_) if !usable => FieldRead::missing(
                    "unsupported_layout",
                    "Declared extent exceeds the supported object size or address space",
                ),
                Some((offset, f)) => read_field(kernel, f, offset, address, size, &parts)?,
            };
            if name == "sock_fprog_kern" && r.status == "observed" {
                if member == "len" {
                    orig_prog_len = r.value.as_deref().and_then(|v| v.parse::<u64>().ok());
                } else if member == "filter" {
                    orig_prog_filter_va = r
                        .target_address
                        .filter(|&a| rrudrok_kernel::processes::is_kvaddr(a));
                }
            }
            // Fields are visited in name order, so the read of f_op precedes private_data.
            if name == "file"
                && member == "f_op"
                && r.target_type == Some("file_operations")
                && field.is_some_and(|f| f.type_info["subtype"]["kind"] == "struct")
            {
                private_type = r
                    .target_address
                    .and_then(|operations| private_file_type(kernel, operations));
            }
            if name == "file" && member == "private_data" && r.kind == Some("pointer") {
                if let Some((symbol, dst)) = private_type {
                    if let Some(target) = r
                        .target_address
                        .filter(|&a| rrudrok_kernel::processes::is_kvaddr(a))
                    {
                        r.target_type = Some(dst);
                        r.detail = Some(symbol);
                        pending.insert((dst, target));
                    }
                }
            }
            put.execute(params![
                name,
                owner,
                member,
                r.status,
                r.address,
                r.bit_offset,
                r.bit_width,
                r.kind,
                r.value,
                r.bytes,
                r.target_type,
                r.target_address.map(|a| format!("{a:016x}")),
                r.detail
            ])?;
            for s in &r.spans {
                provenance.execute(params![
                    name,
                    owner,
                    member,
                    s.offset,
                    format!("{:016x}", s.physical),
                    s.file,
                    s.length
                ])?;
            }
            if let Some(target) = r
                .target_address
                .filter(|&a| rrudrok_kernel::processes::is_kvaddr(a))
            {
                if let Some(&(_, _, expected)) = LINKS.iter().find(|&&(src, f, dst)| {
                    src == name && f == member && Some(dst) == r.target_type
                }) {
                    if field.is_some_and(|f| f.type_info["subtype"]["kind"] == "struct")
                        && !seen.contains(&(expected, target))
                    {
                        pending.insert((expected, target));
                    }
                }
            }
        }
        if name == "sock_fprog_kern" {
            if let (Some(insn_len), Some(filter_va)) = (orig_prog_len, orig_prog_filter_va) {
                let capped = insn_len.min(4096);
                let byte_len = capped.saturating_mul(8);
                if byte_len > 0 {
                    let insn_parts = fragments(kernel, filter_va, byte_len)?;
                    let recovered: u64 = insn_parts.iter().map(|s| s.length).sum();
                    let status = if recovered == byte_len {
                        "observed"
                    } else if recovered > 0 {
                        "partial"
                    } else {
                        "unreadable"
                    };
                    let mut raw_bytes = Vec::with_capacity(byte_len as usize);
                    if status == "observed" {
                        for s in &insn_parts {
                            if let Some(slice) =
                                kernel.case.slice_physical(s.physical, s.length as usize)
                            {
                                raw_bytes.extend_from_slice(slice);
                            }
                        }
                    }
                    let summary = (status == "observed" && raw_bytes.len() == byte_len as usize)
                        .then(|| decode_cbpf_summary(&raw_bytes));
                    let inline =
                        (status == "observed" && raw_bytes.len() <= 32).then_some(raw_bytes);
                    put.execute(params![
                        "sock_fprog_kern",
                        owner,
                        "filter_insns",
                        status,
                        format!("{filter_va:016x}"),
                        0u64,
                        byte_len * 8,
                        "array",
                        (status == "observed").then(|| format!("{insn_len} insns ({byte_len}B)")),
                        inline,
                        Option::<String>::None,
                        Option::<String>::None,
                        summary,
                    ])?;
                    for s in &insn_parts {
                        provenance.execute(params![
                            "sock_fprog_kern",
                            owner,
                            "filter_insns",
                            s.offset,
                            format!("{:016x}", s.physical),
                            s.file,
                            s.length
                        ])?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Deterministic factual summary of Linux classic BPF (`sock_filter[N]`) instructions.
pub(crate) fn decode_cbpf_summary(raw: &[u8]) -> String {
    let mut ops = Vec::new();
    for (idx, chunk) in raw.chunks_exact(8).enumerate() {
        if idx >= 16 {
            ops.push(format!("... (+{} more insns)", raw.len() / 8 - 16));
            break;
        }
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        let jt = chunk[2];
        let jf = chunk[3];
        let k = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        let class = code & 0x07;
        let text = match class {
            0x00 | 0x01 => {
                let reg = if class == 0x00 { "ld" } else { "ldx" };
                let sz = match code & 0x18 {
                    0x00 => "",
                    0x08 => "h",
                    0x10 => "b",
                    _ => "?",
                };
                match code & 0xe0 {
                    0x20 => format!("{reg}{sz} [{k}]"),
                    0x40 => format!("{reg}{sz} [x+{k}]"),
                    0x00 => format!("{reg}{sz} #{k:#x}"),
                    0x60 => format!("{reg}{sz} M[{k}]"),
                    0x80 => format!("{reg}{sz} len"),
                    0xa0 => format!("{reg}{sz} 4*([{k}]&0xf)"),
                    _ => format!("{reg}{sz} op={code:#x} k={k:#x}"),
                }
            }
            0x02 => format!("st M[{k}]"),
            0x03 => format!("stx M[{k}]"),
            0x04 => {
                let op = match code & 0xf0 {
                    0x00 => "add",
                    0x10 => "sub",
                    0x20 => "mul",
                    0x30 => "div",
                    0x40 => "or",
                    0x50 => "and",
                    0x60 => "lsh",
                    0x70 => "rsh",
                    0x80 => "neg",
                    0x90 => "mod",
                    0xa0 => "xor",
                    _ => "alu",
                };
                if (code & 0x08) != 0 {
                    format!("{op} x")
                } else {
                    format!("{op} #{k:#x}")
                }
            }
            0x05 => {
                let op = match code & 0xf0 {
                    0x00 => "ja",
                    0x10 => "jeq",
                    0x20 => "jgt",
                    0x30 => "jge",
                    0x40 => "jset",
                    _ => "jmp",
                };
                if op == "ja" {
                    format!("ja +{k}")
                } else {
                    let src = if (code & 0x08) != 0 {
                        "x".into()
                    } else {
                        format!("#{k:#x}")
                    };
                    format!("{op} {src} (+{jt},+{jf})")
                }
            }
            0x06 => match code & 0x18 {
                0x10 => "ret a".into(),
                0x08 => "ret x".into(),
                _ => format!("ret #{k} ({k:#x})"),
            },
            0x07 => {
                if (code & 0xf8) == 0x80 {
                    "txa".into()
                } else {
                    "tax".into()
                }
            }
            _ => format!("code={code:#x} k={k:#x}"),
        };
        ops.push(text);
    }
    ops.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use memmap2::MmapMut;
    use rrudrok_core::{
        capture::PhysRange,
        isf::{IsfBaseType, IsfSymbol, IsfUserType},
        paging::PageTable,
    };
    use serde_json::{json, Value};
    use std::{
        collections::{BTreeMap, HashMap},
        sync::Arc,
    };

    const BASE: u64 = 0xffff800000000000;
    fn fixture() -> LinuxKernel {
        let mut bytes = MmapMut::map_anon(4096).unwrap();
        bytes[0..8].copy_from_slice(&(BASE + 128).to_le_bytes());
        bytes[128..136].copy_from_slice(&(BASE + 240).to_le_bytes());
        bytes[240..244].copy_from_slice(&3u32.to_le_bytes());
        bytes[244..252].copy_from_slice(b"abcdWXYZ");
        for (offset, target) in [(400, 2048), (408, 300), (440, 2080), (448, 340)] {
            bytes[offset..offset + 8].copy_from_slice(&(BASE + target).to_le_bytes());
        }
        bytes[300..304].copy_from_slice(&13u32.to_le_bytes());
        let ranges = vec![
            PhysRange {
                start: 0,
                end: 248,
                status: RangeStatus::Selected,
                payload_offset: Some(32),
            },
            PhysRange {
                start: 248,
                end: 250,
                status: RangeStatus::PolicyExcluded,
                payload_offset: None,
            },
            PhysRange {
                start: 250,
                end: 4096,
                status: RangeStatus::Selected,
                payload_offset: Some(312),
            },
        ];
        let case = Arc::new(DumpCase {
            directory: Default::default(),
            image_path: Default::default(),
            ledger_path: Default::default(),
            manifest: Value::Null,
            capture_record: None,
            manifest_sha256: String::new(),
            image_size: 4158,
            ranges,
            map: bytes.make_read_only().unwrap(),
            observed_offsets: Some(vec![0, 0, 250]),
            ram_ranges: vec![(0, 4096)],
            selected_bytes: 4094,
            policy_excluded_bytes: 2,
        });
        let pointer = |name| json!({"kind":"pointer","subtype":{"kind":"struct","name":name}});
        let mut types = HashMap::new();
        for (name, size, members) in [
            ("sock", 8, vec![("sk_filter", 0, pointer("sk_filter"))]),
            ("sk_filter", 8, vec![("prog", 0, pointer("bpf_prog"))]),
            (
                "file",
                16,
                vec![
                    ("f_op", 0, pointer("file_operations")),
                    (
                        "private_data",
                        8,
                        json!({"kind":"pointer","subtype":{"kind":"void"}}),
                    ),
                ],
            ),
            (
                "eventfd_ctx",
                4,
                vec![("count", 0, json!({"kind":"base","name":"u32"}))],
            ),
            (
                "bpf_prog",
                12,
                vec![
                    ("len", 0, json!({"kind":"base","name":"u32"})),
                    (
                        "tag",
                        4,
                        json!({"kind":"array","count":8,"subtype":{"kind":"base","name":"u8"}}),
                    ),
                ],
            ),
        ] {
            types.insert(
                name.to_owned(),
                IsfUserType {
                    kind: "struct".into(),
                    size,
                    fields: members
                        .into_iter()
                        .map(|(k, offset, type_info)| {
                            (
                                k.to_owned(),
                                IsfField {
                                    offset,
                                    type_info,
                                    anonymous: false,
                                },
                            )
                        })
                        .collect(),
                },
            );
        }
        let isf = Isf {
            symbols: HashMap::from([(
                "eventfd_fops".into(),
                IsfSymbol {
                    address: BASE + 2048,
                    type_info: None,
                },
            )]),
            sorted_symbols: vec![],
            enums: Default::default(),
            user_types: types,
            base_types: [("u32", 4), ("u8", 1)]
                .into_iter()
                .map(|(name, size)| {
                    (
                        name.to_owned(),
                        IsfBaseType {
                            size,
                            signed: false,
                            kind: "int".into(),
                        },
                    )
                })
                .collect(),
        };
        LinuxKernel {
            layer: PageTable::from_observations(case.clone(), 0, BTreeMap::from([(BASE, 0)])),
            case,
            isf: Arc::new(isf),
            relocation: 0,
            root_pgt_physical: 0,
            banner_physical: 0,
            direct_base: 0,
            vmemmap_base: 0,
        }
    }
    #[test]
    fn kernel_inventory_keeps_lime_offsets_typed_links_and_partial_fields() -> Result<()> {
        let kernel = fixture();
        let db = Connection::open_in_memory()?;
        db.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE inputs(input_id TEXT PRIMARY KEY);
            INSERT INTO inputs VALUES('lime:primary'); CREATE TABLE task_obs(task_addr BLOB); CREATE TABLE socket_obs(socket_addr BLOB)")?;
        db.execute_batch(include_str!("../sql/core_inventory.sql"))?;
        db.execute_batch(include_str!("../sql/kernel_inventory.sql"))?;
        for addr in [BASE, BASE + 16, BASE + 4096] {
            db.execute("INSERT INTO socket_obs VALUES(?)", [addr.to_be_bytes()])?;
        }
        save_physical(&db, &kernel.case)?;
        save_fields(
            &db,
            &kernel,
            BTreeSet::from([("file", BASE + 400), ("file", BASE + 440)]),
        )?;
        let eventfds=db.prepare("SELECT owner_address,value_text FROM kernel_field_reads WHERE owner_type='eventfd_ctx' AND member='count'")?
            .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            eventfds,
            vec![(format!("{:016x}", BASE + 300), "13".into())]
        );
        let source:String=db.query_row("SELECT detail FROM kernel_field_reads WHERE target_type='eventfd_ctx' AND member='private_data'",[],|r|r.get(0))?;
        assert_eq!(source, "eventfd_fops");
        let statuses=db.prepare("SELECT status, value_text FROM kernel_field_reads WHERE owner_type='sock' ORDER BY owner_address")?
            .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            statuses,
            vec![
                ("observed".into(), Some(format!("0x{:x}", BASE + 128))),
                ("observed".into(), Some("0x0".into())),
                ("unreadable".into(), None)
            ]
        );
        let len:String=db.query_row("SELECT value_text FROM kernel_field_reads WHERE owner_type='bpf_prog' AND member='len'",[],|r|r.get(0))?;
        assert_eq!(len, "3");
        let tag: String = db.query_row(
            "SELECT status FROM kernel_field_reads WHERE owner_type='bpf_prog' AND member='tag'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(tag, "partial");
        let spans=db.prepare("SELECT relative_offset,physical_address,source_offset,byte_length FROM kernel_field_spans WHERE member='tag' ORDER BY relative_offset")?
            .query_map([],|r|Ok((r.get::<_,u64>(0)?,r.get::<_,String>(1)?,r.get::<_,u64>(2)?,r.get::<_,u64>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            spans,
            vec![
                (0, format!("{:016x}", 244), 276, 4),
                (6, format!("{:016x}", 250), 312, 2)
            ]
        );
        let gap: String = db.query_row(
            "SELECT status FROM memory_extents WHERE region_index=1",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(gap, "policy_excluded");
        let tail: Vec<u8> = db.query_row(
            "SELECT data FROM memory_extents WHERE region_index=2",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(&tail[..2], b"YZ");
        Ok(())
    }

    #[test]
    fn partial_physical_store_preserves_the_readable_prefix() -> Result<()> {
        let LinuxKernel { case, layer, .. } = fixture();
        drop(layer);
        let mut case = Arc::try_unwrap(case).ok().unwrap();
        case.ranges.push(PhysRange {
            start: 8192,
            end: 8210,
            status: RangeStatus::Selected,
            payload_offset: Some(4200),
        });
        case.observed_offsets.as_mut().unwrap().push(4094);
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE inputs(input_id TEXT PRIMARY KEY); INSERT INTO inputs VALUES('lime:primary');")?;
        db.execute_batch(include_str!("../sql/core_inventory.sql"))?;
        save_physical(&db, &case)?;
        let extents=db.prepare("SELECT status,byte_length FROM memory_extents WHERE region_index=3 ORDER BY relative_offset")?
            .query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,u64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(extents, vec![("zero".into(), 2), ("read_error".into(), 16)]);
        assert_eq!(
            db.query_row("SELECT inventory_status FROM memory_sources", [], |r| {
                r.get::<_, String>(0)
            })?,
            "partial"
        );
        Ok(())
    }
}
