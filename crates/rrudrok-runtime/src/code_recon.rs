//! x86-64 machine-code disassembly, CFG construction, SysV/Rust lifting, and pseudocode rendering.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind,
    Register,
};
use rayon::prelude::*;
use rrudrok_core::elf_core::ElfCore;
use rrudrok_core::elf_image::{demangle_symbol, ElfAnalysisContext, SymbolInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub const MAX_PSEUDOCODE_INSTRUCTIONS: usize = 4000;
pub const MAX_INLINE_EXPR_LEN: usize = 256;
pub const MAX_FUNCTION_SPAN: usize = 256 << 10;
pub const MAX_DECODED_FUNCTIONS: usize = 8000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedInsn {
    pub pc: String,
    pub raw: String,
    pub size: usize,
    pub mnemonic: String,
    pub op_str: String,
    pub target: Option<String>,
    pub target_name: Option<String>,
    pub file_offset: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgBlock {
    pub start: String,
    pub end: String,
    pub instructions: usize,
    pub terminator: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CfgEdge {
    pub source: String,
    pub target: Option<String>,
    pub kind: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallSite {
    pub pc: String,
    pub caller: String,
    pub target: Option<String>,
    pub target_name: Option<String>,
    pub args: Vec<String>,
    pub tail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiteralRef {
    pub pc: String,
    pub address: String,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PseudocodeOutput {
    pub text: String,
    pub line_map: Vec<serde_json::Value>,
    pub mode: String,
    pub complete: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ReconstructedFunction {
    pub start: u64,
    pub end: u64,
    pub name: Option<String>,
    pub display_name: String,
    pub name_source: String,
    pub module: Option<String>,
    pub module_path: Option<String>,
    pub boundary: String,
    pub reasons: Vec<String>,
    pub instructions: Vec<DecodedInsn>,
    pub disassembly_text: String,
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
    pub calls: Vec<CallSite>,
    pub pseudocode: Option<PseudocodeOutput>,
    pub rust_view: Option<crate::rust_view::RustView>,
    pub literals: Vec<LiteralRef>,
    pub gaps: Vec<serde_json::Value>,
    pub complete: bool,
    pub cfg_closed: bool,
    pub issues: Vec<String>,
    pub fragments: Vec<(u64, Option<u64>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
pub struct CodeReport {
    pub status: String,
    pub functions: Vec<ReconstructedFunction>,
    pub all_calls: Vec<CallSite>,
    pub issues: Vec<String>,
}

/// Pure-Rust SHA-1 implementation for relocation-masked std function fingerprinting.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &val) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
    }
    out
}

pub fn masked_function_signature(code: &[u8]) -> Option<String> {
    if code.len() < 24 {
        return None;
    }
    let mut data = code.to_vec();
    let n = data.len();
    let mut i = 0usize;
    while i < n {
        let b = data[i];
        if (b == 0xE8 || b == 0xE9) && i + 5 <= n {
            data[i + 1..i + 5].fill(0);
            i += 5;
            continue;
        }
        if b == 0x0F && i + 6 <= n && (0x80..=0x8F).contains(&data[i + 1]) {
            data[i + 2..i + 6].fill(0);
            i += 6;
            continue;
        }
        if i + 6 <= n
            && (data[i + 1] & 0xC7) == 0x05
            && matches!(
                b,
                0x8D | 0x8B
                    | 0x89
                    | 0x3B
                    | 0x39
                    | 0x03
                    | 0x2B
                    | 0x33
                    | 0x23
                    | 0x0B
                    | 0x85
                    | 0x87
                    | 0xFF
                    | 0x80
                    | 0x81
                    | 0x83
                    | 0xC7
                    | 0xC6
                    | 0x10
                    | 0x11
                    | 0x28
                    | 0x29
                    | 0x6F
                    | 0x7F
            )
        {
            data[i + 2..i + 6].fill(0);
            i += 6;
            continue;
        }
        i += 1;
    }
    let mut input = Vec::with_capacity(4 + data.len());
    input.extend_from_slice(&(code.len() as u32).to_le_bytes());
    input.extend_from_slice(&data);
    let digest = sha1_digest(&input);
    Some(hex::encode(&digest[..10]))
}

pub fn enrich_rust_signatures(
    ctx: &mut ElfAnalysisContext,
    core: &ElfCore,
    signatures: &HashMap<String, String>,
) {
    if signatures.is_empty() {
        return;
    }
    let mut newly_named: Vec<(u64, u64, String, String)> = Vec::new();
    for (start, end, name, path) in &mut ctx.functions {
        if !name.starts_with("sub_") || *end <= *start || (*end - *start) > (1 << 20) {
            continue;
        }
        if let Some(code) = core.read_virt(*start, (*end - *start) as usize) {
            if let Some(sig) = masked_function_signature(&code) {
                if let Some(resolved) = signatures.get(&sig) {
                    *name = resolved.clone();
                    newly_named.push((*start, *end, resolved.clone(), path.clone()));
                }
            }
        }
    }
    for (start, end, name, path) in newly_named {
        ctx.symbols_by_addr
            .entry(start)
            .and_modify(|sym| {
                sym.name = name.clone();
                if sym.size == 0 {
                    sym.size = end.saturating_sub(start);
                }
            })
            .or_insert_with(|| SymbolInfo {
                addr: start,
                size: end.saturating_sub(start),
                raw_name: name.clone(),
                name,
                image_path: path,
                is_plt: false,
            });
    }
}

// A Rust process may contain libc/loader frames. Do not switch those modules'
// output merely because the main executable was identified as Rust.
fn rust_output_for_function(
    rust_target: bool, main_image: &str, image: &str, name: &str,
    ctx: &ElfAnalysisContext, start: u64,
) -> bool {
    if !rust_target || ctx.symbols_by_addr.get(&start).is_some_and(|s| s.is_plt) {
        return false;
    }
    if !main_image.is_empty() && clean_image_path(image) == main_image {
        return true;
    }
    // Frame lookup returns a display name; use the original symbol for language detection.
    let name = ctx.symbols_by_addr.get(&start)
        .map(|symbol| symbol.raw_name.as_str()).unwrap_or(name);
    let rust_symbol = name.starts_with("_R")
        || (name.starts_with("_ZN") && name.contains("17h") && name.ends_with('E'));
    rust_symbol && rustc_demangle::try_demangle(name).is_ok()
}

pub fn reconstruct_code(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    rust_abi: bool,
    extra_seed_pcs: &[u64],
) -> CodeReport {
    reconstruct_code_scoped(core, ctx, rust_abi, extra_seed_pcs, None)
}

pub fn reconstruct_code_scoped(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    rust_abi: bool,
    extra_seed_pcs: &[u64],
    selected_starts: Option<&HashSet<u64>>,
) -> CodeReport {
    let main_path = core.main_image_path().unwrap_or("");
    let main_base = main_path.strip_suffix(" (deleted)").unwrap_or(main_path);

    let mut worklist: Vec<(u64, u64, String, String, String, String)> = Vec::new();
    let mut seen_starts: HashSet<u64> = HashSet::new();

    // 1. Prioritize functions from the main executable image.
    for &(start, end, ref raw_name, ref img_path) in &ctx.functions {
        if end <= start || seen_starts.contains(&start) {
            continue;
        }
        let img_clean = img_path.strip_suffix(" (deleted)").unwrap_or(img_path);
        let is_main = !main_base.is_empty() && img_clean == main_base;
        if is_main {
            seen_starts.insert(start);
            let name_source = if raw_name.starts_with("sub_") {
                "eh_frame"
            } else if rust_abi
                && ctx
                    .symbols_by_addr
                    .get(&start)
                    .map(|s| !s.is_plt)
                    .unwrap_or(false)
            {
                "signature_or_dynsym"
            } else {
                "dynsym"
            };
            worklist.push((
                start,
                end,
                raw_name.clone(),
                img_path.clone(),
                "eh_frame_or_sym".to_string(),
                name_source.to_string(),
            ));
        }
    }

    // 2. Include shared library / frame-hit functions up to total budget.
    for &pc in extra_seed_pcs {
        if let Some((name, Some(start), img)) = ctx.resolve_address(pc) {
            if seen_starts.contains(&start) {
                continue;
            }
            if let Some((_, f_end, _, _)) = ctx.functions.iter().find(|f| f.0 == start) {
                if *f_end > start {
                    seen_starts.insert(start);
                    worklist.push((
                        start,
                        *f_end,
                        name,
                        img.to_string(),
                        "frame_target".to_string(),
                        "dynsym".to_string(),
                    ));
                }
            }
        }
    }

    // Only walk all functions across modules if the main executable image yielded zero
    // functions (avoids reconstructing thousands of unrelated libc/libstdc++ routines).
    if worklist.is_empty() {
        for &(start, end, ref raw_name, ref img_path) in &ctx.functions {
            if worklist.len() >= MAX_DECODED_FUNCTIONS {
                break;
            }
            if end <= start || seen_starts.contains(&start) {
                continue;
            }
            seen_starts.insert(start);
            let name_source = if raw_name.starts_with("sub_") {
                "eh_frame"
            } else {
                "dynsym"
            };
            worklist.push((
                start,
                end,
                raw_name.clone(),
                img_path.clone(),
                "eh_frame_or_sym".to_string(),
                name_source.to_string(),
            ));
        }
    }

    // 3. Fallback call-following discovery for main images lacking FDEs (e.g., static musl).
    if worklist.len() < 4 {
        let mut fallback_ctx = ElfAnalysisContext {
            images: ctx.images.clone(),
            symbols_by_addr: ctx.symbols_by_addr.clone(),
            got_slots: ctx.got_slots.clone(),
            functions: ctx.functions.clone(),
        };
        discover_eh_less_functions(core, &mut fallback_ctx);
        for &(fs, fe, ref raw_name, ref img_path) in &fallback_ctx.functions {
            if worklist.len() >= MAX_DECODED_FUNCTIONS || seen_starts.contains(&fs) {
                continue;
            }
            if ctx.functions.iter().any(|&(s, e, _, _)| s <= fs && fs < e) {
                continue;
            }
            seen_starts.insert(fs);
            worklist.push((
                fs,
                fe,
                raw_name.clone(),
                img_path.clone(),
                "call_discovery".to_string(),
                if raw_name.starts_with("sub_") {
                    "none".to_string()
                } else {
                    "dynsym".to_string()
                },
            ));
        }
    }

    if let Some(selected) = selected_starts {
        if rust_abi {
            // Rust's explicit scope can include otherwise undiscovered shared-library ranges.
            let mut present: HashSet<_> = worklist.iter().map(|f| f.0).collect();
            for (start, end, name, path) in &ctx.functions {
                if selected.contains(start) && end > start && present.insert(*start) {
                    worklist.push((
                        *start,
                        *end,
                        name.clone(),
                        path.clone(),
                        "selected_range".into(),
                        if name.starts_with("sub_") { "eh_frame" } else { "dynsym" }.into(),
                    ));
                }
            }
        }
        worklist.retain(|f| selected.contains(&f.0));
    }
    worklist.truncate(MAX_DECODED_FUNCTIONS);

    let mut functions: Vec<ReconstructedFunction> = worklist
        .par_iter()
        .map(|(start, end, raw_name, img_path, boundary, name_source)| {
            reconstruct_one(
                core,
                ctx,
                *start,
                *end,
                raw_name,
                img_path,
                boundary,
                name_source,
                rust_abi,
                rust_output_for_function(rust_abi, main_base, img_path, raw_name, ctx, *start),
            )
        })
        .collect();

    functions.sort_by_key(|f| f.start);

    let mut all_calls = Vec::new();
    for f in &functions {
        all_calls.extend(f.calls.clone());
    }

    let mut issues = Vec::new();
    if worklist.len() >= MAX_DECODED_FUNCTIONS {
        issues.push(format!(
            "function decode budget reached ({MAX_DECODED_FUNCTIONS})"
        ));
    }
    if functions.is_empty() {
        issues.push("no functions reconstructed from executable images".to_string());
    }
    let status = if functions.is_empty() {
        "partial".to_string()
    } else if issues.is_empty() && functions.iter().all(|f| f.complete) {
        "complete".to_string()
    } else {
        "partial".to_string()
    };

    CodeReport {
        status,
        functions,
        all_calls,
        issues,
    }
}

fn clean_image_path(p: &str) -> &str {
    p.strip_suffix(" (deleted)").unwrap_or(p)
}

/// Discover functions in executable segments that lack `.eh_frame` FDEs (e.g., static musl
/// `busybox` / `pause` or stripped binaries) using ELF entrypoints, `.rodata` code pointers,
/// direct `CALL` targets, and post-terminator prologue scanning.
pub fn discover_eh_less_functions(core: &ElfCore, ctx: &mut ElfAnalysisContext) {
    let main_path = core.main_image_path().unwrap_or("");
    let main_clean = clean_image_path(main_path);
    let at_entry = core.auxv_value(9);

    let mut exec_segs: Vec<(u64, u64, String)> = core
        .mappings
        .iter()
        .filter(|m| m.is_executable() && m.is_readable() && !m.path.starts_with('['))
        .map(|m| (m.start, m.end, m.path.clone()))
        .collect();
    // Prioritize the main executable segment first.
    exec_segs.sort_by_key(|s| {
        let is_main = (!main_clean.is_empty() && clean_image_path(&s.2) == main_clean)
            || at_entry.map(|e| e >= s.0 && e < s.1).unwrap_or(false);
        if is_main {
            (0u8, s.0)
        } else {
            (1u8, s.0)
        }
    });

    let mut added = false;
    for (seg_start, seg_end, seg_path) in exec_segs {
        let existing_in_seg = ctx
            .functions
            .iter()
            .filter(|&&(fs, _, _, _)| fs >= seg_start && fs < seg_end)
            .count();
        // Binaries/libs with `.eh_frame` FDEs or dense symbol tables already have >= 8 entries.
        if existing_in_seg >= 8 {
            continue;
        }
        let seg_clean = clean_image_path(&seg_path);
        let span = (seg_end.saturating_sub(seg_start)).min(4 << 20);
        if span < 16 {
            continue;
        }

        let mut targets: BTreeSet<u64> = BTreeSet::new();

        // 1. Seed AT_ENTRY, ELF e_entry, thread RIPs, and existing dynamic/local symbols.
        if let Some(entry) = at_entry {
            if entry >= seg_start && entry < seg_end {
                targets.insert(entry);
            }
        }
        for pr in &core.prstatus {
            if pr.rip >= seg_start && pr.rip < seg_end {
                targets.insert(pr.rip);
            }
        }
        for (&sym_addr, sym) in &ctx.symbols_by_addr {
            if sym_addr >= seg_start && sym_addr < seg_end && !sym.is_plt {
                targets.insert(sym_addr);
            }
        }
        for &(fs, _, _, _) in &ctx.functions {
            if fs >= seg_start && fs < seg_end {
                targets.insert(fs);
            }
        }

        // Check lowest mapping for this image to extract e_entry if ELF header is resident.
        let mut elf_hdr_skip = 0u64;
        if let Some(base_map) = core
            .mappings
            .iter()
            .filter(|m| {
                m.is_readable() && !seg_clean.is_empty() && clean_image_path(&m.path) == seg_clean
            })
            .min_by_key(|m| m.start)
        {
            if let Some(hdr) = core.read_virt(base_map.start, 64) {
                if hdr.starts_with(b"\x7fELF") && hdr.len() >= 64 {
                    let e_type = u16::from_le_bytes([hdr[16], hdr[17]]);
                    let e_entry_raw = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
                    let entry = if e_type == 3 {
                        base_map.start.wrapping_add(e_entry_raw)
                    } else {
                        e_entry_raw
                    };
                    if entry >= seg_start && entry < seg_end {
                        targets.insert(entry);
                    }
                    if base_map.start == seg_start {
                        let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
                        let e_phentsize = u16::from_le_bytes([hdr[54], hdr[55]]) as u64;
                        let e_phnum = u16::from_le_bytes([hdr[56], hdr[57]]) as u64;
                        elf_hdr_skip = e_phoff.saturating_add(e_phentsize * e_phnum).min(4096);
                    }
                }
            }
        }

        // 2. Scan readable data mappings of the same binary for function pointer tables (e.g. busybox applets).
        if !seg_clean.is_empty() {
            for dm in &core.mappings {
                if dm.is_executable()
                    || !dm.is_readable()
                    || clean_image_path(&dm.path) != seg_clean
                {
                    continue;
                }
                let dspan = (dm.end.saturating_sub(dm.start)).min(2 << 20) as usize;
                let Some(dbytes) = core.read_virt(dm.start, dspan) else {
                    continue;
                };
                for chunk in dbytes.chunks_exact(8) {
                    let ptr = u64::from_le_bytes(chunk.try_into().unwrap());
                    if ptr < seg_start.saturating_add(elf_hdr_skip) || ptr >= seg_start + span {
                        continue;
                    }
                    if let Some(probe) = core.read_virt(ptr, 16) {
                        if looks_like_x64_prologue(&probe, ptr) {
                            targets.insert(ptr);
                        }
                    }
                }
            }
        }

        // 3. Linear disassembly scan in page-tolerant chunks for CALL targets and post-terminator prologues.
        let scan_end = seg_start + span;
        let mut cursor = seg_start.saturating_add(elf_hdr_skip);
        let chunk_sz: u64 = 256 << 10;
        while cursor < scan_end {
            let cur_len = ((scan_end - cursor).min(chunk_sz)) as usize;
            if let Some(bytes) = core.read_virt(cursor, cur_len) {
                scan_chunk_for_functions(&bytes, cursor, seg_start, scan_end, &mut targets);
                cursor += cur_len as u64;
            } else {
                // Step by 4 KiB page if a chunk contains uncaptured/zero-fill holes.
                let page_end = (cursor + chunk_sz).min(scan_end);
                while cursor < page_end {
                    let plen = ((page_end - cursor).min(4096)) as usize;
                    if let Some(pbytes) = core.read_virt(cursor, plen) {
                        scan_chunk_for_functions(
                            &pbytes,
                            cursor,
                            seg_start,
                            scan_end,
                            &mut targets,
                        );
                    }
                    cursor += plen as u64;
                }
            }
        }

        if elf_hdr_skip == 0 && targets.is_empty() {
            targets.insert(seg_start);
        }

        let sorted: Vec<u64> = targets.into_iter().collect();
        for idx in 0..sorted.len() {
            let fs = sorted[idx];
            // Never split or duplicate an already known function interval.
            if ctx
                .functions
                .iter()
                .any(|&(es, ee, _, _)| es <= fs && fs < ee)
            {
                continue;
            }
            let next_bound = sorted
                .get(idx + 1)
                .copied()
                .unwrap_or(scan_end)
                .min(scan_end);
            let mut fe = next_bound.min(fs.saturating_add(MAX_FUNCTION_SPAN as u64));
            if fe <= fs {
                continue;
            }
            if let Some(body) = core.read_virt(fs, (fe - fs) as usize) {
                let mut trimmed = body.len();
                while trimmed > 16
                    && matches!(body[trimmed - 1], 0x90 | 0xcc)
                    && matches!(body[trimmed - 2], 0x90 | 0xcc | 0xc3 | 0xeb | 0xe9)
                {
                    trimmed -= 1;
                }
                fe = fs + trimmed as u64;
            }
            let name = ctx
                .symbols_by_addr
                .get(&fs)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| format!("sub_{fs:x}"));
            ctx.functions.push((fs, fe, name, seg_path.clone()));
            added = true;
        }
    }

    if added {
        ctx.functions.sort_by_key(|f| f.0);
    }
}

fn looks_like_x64_prologue(probe: &[u8], ip: u64) -> bool {
    if probe.len() < 4
        || probe.starts_with(&[0x00, 0x00])
        || probe.starts_with(&[0xcc, 0xcc])
        || probe.starts_with(&[0x90, 0x90])
    {
        return false;
    }
    // `endbr64`, `push rbp; mov rbp, rsp`, `sub rsp, imm`, or callee-saved `push`.
    if probe.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) || probe.starts_with(&[0x55, 0x48, 0x89, 0xe5])
    {
        return true;
    }
    let mut decoder = Decoder::with_ip(64, probe, ip, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    if !decoder.can_decode() {
        return false;
    }
    decoder.decode_out(&mut insn);
    if insn.is_invalid() {
        return false;
    }
    matches!(insn.mnemonic(), Mnemonic::Endbr64)
        || (insn.mnemonic() == Mnemonic::Push
            && matches!(
                insn.op0_register(),
                iced_x86::Register::RBP
                    | iced_x86::Register::RBX
                    | iced_x86::Register::R12
                    | iced_x86::Register::R13
                    | iced_x86::Register::R14
                    | iced_x86::Register::R15
            ))
        || (insn.mnemonic() == Mnemonic::Sub && insn.op0_register() == iced_x86::Register::RSP)
}

fn scan_chunk_for_functions(
    bytes: &[u8],
    chunk_va: u64,
    seg_start: u64,
    scan_end: u64,
    targets: &mut BTreeSet<u64>,
) {
    let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut after_term = false;
    let mut insn_count = 0usize;
    while decoder.can_decode() && insn_count < 1_000_000 {
        insn_count += 1;
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            after_term = false;
            continue;
        }
        let off = (insn.ip() - chunk_va) as usize;
        if insn.len() == 2 && bytes.get(off..off + 2) == Some(&[0x00, 0x00]) {
            after_term = true;
            continue;
        }
        if insn.flow_control() == FlowControl::Call && insn.op0_kind() == OpKind::NearBranch64 {
            let t = insn.near_branch_target();
            if t >= seg_start && t < scan_end {
                targets.insert(t);
            }
        }
        if after_term {
            let slice = &bytes[off..bytes.len().min(off + 16)];
            if matches!(
                insn.mnemonic(),
                Mnemonic::Endbr64 | Mnemonic::Int3 | Mnemonic::Nop
            ) {
                if insn.mnemonic() == Mnemonic::Endbr64 {
                    targets.insert(insn.ip());
                    after_term = false;
                }
                // keep `after_term = true` across int3/nop padding
            } else if looks_like_x64_prologue(slice, insn.ip()) {
                targets.insert(insn.ip());
                after_term = false;
            } else {
                after_term = false;
            }
        }
        if matches!(
            insn.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Interrupt
                | FlowControl::Exception
        ) {
            after_term = true;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconstruct_one(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    start: u64,
    end: u64,
    raw_name: &str,
    img_path: &str,
    boundary: &str,
    name_source: &str,
    rust_abi: bool,
    rust_source: bool,
) -> ReconstructedFunction {
    let span = ((end - start) as usize).min(MAX_FUNCTION_SPAN);
    let bytes_opt = core.read_virt(start, span);
    let mut issues = Vec::new();
    let mut gaps = Vec::new();
    let raw_bytes = if let Some(full) = bytes_opt {
        full
    } else if let Some(seg) = core.segment_at(start) {
        let avail = seg
            .p_vaddr
            .saturating_add(seg.p_filesz)
            .saturating_sub(start)
            .min(span as u64) as usize;
        if avail > 0 && avail < span {
            if let Some(prefix) = core.read_virt(start, avail) {
                gaps.push(serde_json::json!({
                    "start": format!("{:#x}", start.saturating_add(avail as u64)),
                    "size": span - avail,
                    "reason": "unmapped_or_uncaptured"
                }));
                issues.push(
                    "partial function code bytes recovered; trailing gap excluded".to_string(),
                );
                prefix
            } else {
                gaps.push(serde_json::json!({
                    "start": format!("{start:#x}"),
                    "size": span,
                    "reason": "unmapped_or_uncaptured"
                }));
                issues.push("function code bytes unavailable".to_string());
                Vec::new()
            }
        } else {
            gaps.push(serde_json::json!({
                "start": format!("{start:#x}"),
                "size": span,
                "reason": "unmapped_or_uncaptured"
            }));
            issues.push("function code bytes unavailable".to_string());
            Vec::new()
        }
    } else {
        gaps.push(serde_json::json!({
            "start": format!("{start:#x}"),
            "size": span,
            "reason": "unmapped_or_uncaptured"
        }));
        issues.push("function code bytes unavailable".to_string());
        Vec::new()
    };
    let file_offset = core
        .segment_at(start)
        .map(|s| s.p_offset + (start - s.p_vaddr));

    let module_name = img_path
        .strip_suffix(" (deleted)")
        .unwrap_or(img_path)
        .rsplit('/')
        .next()
        .map(|s| s.to_string());

    let display_name = if raw_name.starts_with("sub_") {
        raw_name.to_string()
    } else {
        let base = raw_name.split('@').next().unwrap_or(raw_name);
        demangle_symbol(base)
    };
    let name_opt = if raw_name.starts_with("sub_") {
        None
    } else {
        Some(raw_name.to_string())
    };

    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");

    let mut decoded = Vec::new();
    let mut raw_insns = Vec::new();
    let mut disasm_lines = Vec::new();
    let mut decoder = Decoder::with_ip(64, &raw_bytes, start, DecoderOptions::NONE);
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let insn_off = (insn.ip() - start) as usize;
        let insn_raw = &raw_bytes[insn_off..insn_off + insn.len()];
        let mut op_text = String::new();
        formatter.format(&insn, &mut op_text);
        let mut parts = op_text.splitn(2, ' ');
        let mnemonic = parts.next().unwrap_or("").to_string();
        let op_str = parts.next().unwrap_or("").to_string();

        let (target_hex, target_name) = resolve_insn_target(ctx, &insn, start, end);
        let hex_raw = hex::encode(insn_raw);
        let comment = target_name
            .as_deref()
            .map(|n| format!("    ; {n}"))
            .unwrap_or_default();
        disasm_lines.push(format!(
            "{:#x}:  {:<22} {} {}{}",
            insn.ip(),
            hex_raw,
            mnemonic,
            op_str,
            comment
        ));

        let insn_file_off = file_offset.map(|f| f + (insn.ip() - start));
        decoded.push(DecodedInsn {
            pc: format!("{:#x}", insn.ip()),
            raw: hex_raw,
            size: insn.len(),
            mnemonic,
            op_str,
            target: target_hex,
            target_name,
            file_offset: insn_file_off,
        });
        raw_insns.push(insn);
        if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS + 256 {
            break;
        }
    }

    let (blocks, edges, cfg_closed) = build_cfg(&raw_insns, start, end);
    let (pseudocode, calls, literals) = if raw_insns.is_empty() {
        (None, Vec::new(), Vec::new())
    } else if rust_source {
        if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS {
            (None, extract_basic_calls(&raw_insns, ctx, start), Vec::new())
        } else {
            // Retain call/literal evidence without producing a C-style source body.
            lift_and_render(core, ctx, start, end, &display_name, &raw_insns, &blocks, rust_abi, false)
        }
    } else if raw_insns.len() > MAX_PSEUDOCODE_INSTRUCTIONS {
        let lines: Vec<String> = std::iter::once(
            "// machine listing only: function is larger than the pseudocode budget".to_string(),
        )
        .chain(disasm_lines.iter().cloned())
        .collect();
        let line_map: Vec<serde_json::Value> = (1..=lines.len())
            .map(|idx| serde_json::json!({ "line": idx }))
            .collect();
        (
            Some(PseudocodeOutput {
                text: lines.join("\n"),
                line_map,
                mode: "machine_listing".to_string(),
                complete: false,
                issues: vec!["function is larger than the pseudocode budget".to_string()],
            }),
            extract_basic_calls(&raw_insns, ctx, start),
            Vec::new(),
        )
    } else {
        lift_and_render(
            core,
            ctx,
            start,
            end,
            &display_name,
            &raw_insns,
            &blocks,
            rust_abi,
            true,
        )
    };

    let complete = !decoded.is_empty() && gaps.is_empty() && issues.is_empty();
    let fragments = if !raw_bytes.is_empty() {
        vec![(start, file_offset, raw_bytes)]
    } else {
        Vec::new()
    };

    let rust_view = rust_source.then(|| crate::rust_view::render(
        start,
        end,
        &raw_insns,
        complete && raw_insns.last().is_some_and(|i| i.next_ip() == end),
    ));
    ReconstructedFunction {
        start,
        end,
        name: name_opt,
        display_name,
        name_source: name_source.to_string(),
        module: module_name,
        module_path: (!img_path.is_empty()).then(|| img_path.to_string()),
        boundary: boundary.to_string(),
        reasons: Vec::new(),
        instructions: decoded,
        disassembly_text: disasm_lines.join("\n"),
        blocks,
        edges,
        calls,
        pseudocode,
        rust_view,
        literals,
        gaps,
        complete,
        cfg_closed,
        issues,
        fragments,
    }
}

fn resolve_insn_target(
    ctx: &ElfAnalysisContext,
    insn: &Instruction,
    fn_start: u64,
    fn_end: u64,
) -> (Option<String>, Option<String>) {
    match insn.flow_control() {
        FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
            if matches!(
                insn.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                let target = insn.near_branch_target();
                let name = if target >= fn_start && target < fn_end {
                    None
                } else {
                    ctx.resolve_call_target(target)
                        .map(|n| clean_symbol_display(&n))
                };
                (Some(format!("{target:#x}")), name)
            } else if insn.op0_kind() == OpKind::Memory && insn.memory_base() == Register::RIP {
                let got = insn.memory_displacement64();
                let name = ctx
                    .resolve_call_target(got)
                    .map(|n| clean_symbol_display(&n));
                (Some(format!("{got:#x}")), name)
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

fn clean_symbol_display(raw: &str) -> String {
    let no_plt = raw.strip_suffix("@plt").unwrap_or(raw);
    let no_ver = no_plt.split('@').next().unwrap_or(no_plt);
    demangle_symbol(no_ver)
}

fn build_cfg(
    insns: &[Instruction],
    fn_start: u64,
    fn_end: u64,
) -> (Vec<CfgBlock>, Vec<CfgEdge>, bool) {
    if insns.is_empty() {
        return (Vec::new(), Vec::new(), true);
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(insns[0].ip());
    let valid_ips: HashSet<u64> = insns.iter().map(|i| i.ip()).collect();

    for (idx, insn) in insns.iter().enumerate() {
        match insn.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = insn.near_branch_target();
                    if valid_ips.contains(&t) {
                        leaders.insert(t);
                    }
                }
                if idx + 1 < insns.len() {
                    leaders.insert(insns[idx + 1].ip());
                }
            }
            FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Exception
                if idx + 1 < insns.len() =>
            {
                leaders.insert(insns[idx + 1].ip());
            }
            _ => {}
        }
    }

    let leader_vec: Vec<u64> = leaders.iter().copied().collect();
    let mut blocks = Vec::new();
    let mut edges = Vec::new();
    let mut cfg_closed = true;

    for (bi, &bstart) in leader_vec.iter().enumerate() {
        let next_b = leader_vec.get(bi + 1).copied().unwrap_or(u64::MAX);
        let slice_insns: Vec<&Instruction> = insns
            .iter()
            .filter(|i| i.ip() >= bstart && i.ip() < next_b)
            .collect();
        if slice_insns.is_empty() {
            continue;
        }
        let last = slice_insns[slice_insns.len() - 1];
        let bend = last.next_ip();
        let src_hex = format!("{bstart:#x}");

        let terminator = match last.flow_control() {
            FlowControl::Return => "return",
            FlowControl::ConditionalBranch => {
                if matches!(
                    last.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = last.near_branch_target();
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{t:#x}")),
                        kind: "branch_true".to_string(),
                        status: if valid_ips.contains(&t) {
                            "resolved"
                        } else {
                            "external"
                        }
                        .to_string(),
                    });
                }
                if let Some(nxt) = leader_vec.get(bi + 1) {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{nxt:#x}")),
                        kind: "branch_false".to_string(),
                        status: "resolved".to_string(),
                    });
                }
                "conditional_jump"
            }
            FlowControl::UnconditionalBranch => {
                if matches!(
                    last.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = last.near_branch_target();
                    let is_tail = t < fn_start || t >= fn_end;
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{t:#x}")),
                        kind: if is_tail { "tail_call" } else { "jump" }.to_string(),
                        status: if is_tail || valid_ips.contains(&t) {
                            "resolved"
                        } else {
                            "unresolved"
                        }
                        .to_string(),
                    });
                    if is_tail {
                        "tail_call"
                    } else {
                        "jump"
                    }
                } else {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: None,
                        kind: "indirect_jump".to_string(),
                        status: "unresolved".to_string(),
                    });
                    cfg_closed = false;
                    "indirect_jump"
                }
            }
            FlowControl::IndirectBranch => {
                edges.push(CfgEdge {
                    source: src_hex.clone(),
                    target: None,
                    kind: "indirect_jump".to_string(),
                    status: "unresolved".to_string(),
                });
                cfg_closed = false;
                "indirect_jump"
            }
            FlowControl::Exception => "trap",
            _ => {
                if let Some(nxt) = leader_vec.get(bi + 1) {
                    edges.push(CfgEdge {
                        source: src_hex.clone(),
                        target: Some(format!("{nxt:#x}")),
                        kind: "fallthrough".to_string(),
                        status: "resolved".to_string(),
                    });
                }
                "fallthrough"
            }
        };

        blocks.push(CfgBlock {
            start: src_hex,
            end: format!("{bend:#x}"),
            instructions: slice_insns.len(),
            terminator: terminator.to_string(),
        });
    }
    (blocks, edges, cfg_closed)
}

fn extract_basic_calls(
    insns: &[Instruction],
    ctx: &ElfAnalysisContext,
    fn_start: u64,
) -> Vec<CallSite> {
    let mut calls = Vec::new();
    let caller = format!("{fn_start:#x}");
    for insn in insns {
        if insn.flow_control() == FlowControl::Call {
            let (t_hex, t_name) = resolve_insn_target(ctx, insn, fn_start, u64::MAX);
            calls.push(CallSite {
                pc: format!("{:#x}", insn.ip()),
                caller: caller.clone(),
                target: t_hex,
                target_name: t_name,
                args: Vec::new(),
                tail: false,
            });
        }
    }
    calls
}

// ---- SysV x86-64 / Rust Expression Lifter ----

#[derive(Debug, Clone)]
struct Expr {
    text: String,
    value: Option<i64>,
    literal: Option<String>,
    prec: u8,
}

impl Expr {
    fn imm(v: i64) -> Self {
        let text = if (-9..=9).contains(&v) {
            v.to_string()
        } else if v >= 0 {
            format!("{v:#x}")
        } else {
            format!("-{:#x}", v.wrapping_neg())
        };
        Self {
            text,
            value: Some(v),
            literal: None,
            prec: 0,
        }
    }

    fn atom(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            value: None,
            literal: None,
            prec: 0,
        }
    }

    fn paren(&self, level: u8) -> String {
        if self.prec > level {
            format!("({})", self.text)
        } else {
            self.text.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CanonReg {
    Rax,
    Rcx,
    Rdx,
    Rbx,
    Rsi,
    Rdi,
    Rbp,
    Rsp,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
}

impl CanonReg {
    fn from_iced(r: Register) -> Option<(Self, u8, bool)> {
        use CanonReg as C;
        use Register::*;
        Some(match r {
            RAX => (C::Rax, 64, false),
            EAX => (C::Rax, 32, false),
            AX => (C::Rax, 16, false),
            AL => (C::Rax, 8, false),
            AH => (C::Rax, 8, true),
            RCX => (C::Rcx, 64, false),
            ECX => (C::Rcx, 32, false),
            CX => (C::Rcx, 16, false),
            CL => (C::Rcx, 8, false),
            RDX => (C::Rdx, 64, false),
            EDX => (C::Rdx, 32, false),
            DX => (C::Rdx, 16, false),
            DL => (C::Rdx, 8, false),
            RBX => (C::Rbx, 64, false),
            EBX => (C::Rbx, 32, false),
            BX => (C::Rbx, 16, false),
            BL => (C::Rbx, 8, false),
            RSI => (C::Rsi, 64, false),
            ESI => (C::Rsi, 32, false),
            SI => (C::Rsi, 16, false),
            SIL => (C::Rsi, 8, false),
            RDI => (C::Rdi, 64, false),
            EDI => (C::Rdi, 32, false),
            DI => (C::Rdi, 16, false),
            DIL => (C::Rdi, 8, false),
            RBP => (C::Rbp, 64, false),
            EBP => (C::Rbp, 32, false),
            BP => (C::Rbp, 16, false),
            BPL => (C::Rbp, 8, false),
            RSP => (C::Rsp, 64, false),
            ESP => (C::Rsp, 32, false),
            SP => (C::Rsp, 16, false),
            SPL => (C::Rsp, 8, false),
            R8 => (C::R8, 64, false),
            R8D => (C::R8, 32, false),
            R8W => (C::R8, 16, false),
            R8L => (C::R8, 8, false),
            R9 => (C::R9, 64, false),
            R9D => (C::R9, 32, false),
            R9W => (C::R9, 16, false),
            R9L => (C::R9, 8, false),
            R10 => (C::R10, 64, false),
            R10D => (C::R10, 32, false),
            R10W => (C::R10, 16, false),
            R10L => (C::R10, 8, false),
            R11 => (C::R11, 64, false),
            R11D => (C::R11, 32, false),
            R11W => (C::R11, 16, false),
            R11L => (C::R11, 8, false),
            R12 => (C::R12, 64, false),
            R12D => (C::R12, 32, false),
            R12W => (C::R12, 16, false),
            R12L => (C::R12, 8, false),
            R13 => (C::R13, 64, false),
            R13D => (C::R13, 32, false),
            R13W => (C::R13, 16, false),
            R13L => (C::R13, 8, false),
            R14 => (C::R14, 64, false),
            R14D => (C::R14, 32, false),
            R14W => (C::R14, 16, false),
            R14L => (C::R14, 8, false),
            R15 => (C::R15, 64, false),
            R15D => (C::R15, 32, false),
            R15W => (C::R15, 16, false),
            R15L => (C::R15, 8, false),
            _ => return Option::None,
        })
    }

    fn name(&self) -> &'static str {
        match self {
            CanonReg::Rax => "rax",
            CanonReg::Rcx => "rcx",
            CanonReg::Rdx => "rdx",
            CanonReg::Rbx => "rbx",
            CanonReg::Rsi => "rsi",
            CanonReg::Rdi => "rdi",
            CanonReg::Rbp => "rbp",
            CanonReg::Rsp => "rsp",
            CanonReg::R8 => "r8",
            CanonReg::R9 => "r9",
            CanonReg::R10 => "r10",
            CanonReg::R11 => "r11",
            CanonReg::R12 => "r12",
            CanonReg::R13 => "r13",
            CanonReg::R14 => "r14",
            CanonReg::R15 => "r15",
        }
    }
}

fn syscall_name(nr: i64) -> &'static str {
    match nr {
        0 => "read",
        1 => "write",
        2 => "open",
        3 => "close",
        9 => "mmap",
        10 => "mprotect",
        11 => "munmap",
        16 => "ioctl",
        35 => "nanosleep",
        39 => "getpid",
        41 => "socket",
        42 => "connect",
        43 => "accept",
        44 => "sendto",
        45 => "recvfrom",
        46 => "sendmsg",
        47 => "recvmsg",
        49 => "bind",
        50 => "listen",
        56 => "clone",
        59 => "execve",
        60 => "exit",
        62 => "kill",
        202 => "futex",
        231 => "exit_group",
        232 => "epoll_wait",
        257 => "openat",
        281 => "epoll_pwait",
        288 => "accept4",
        319 => "memfd_create",
        _ => "syscall",
    }
}

fn read_rodata_literal(core: &ElfCore, addr: u64) -> Option<(bool, String)> {
    let m = core.find_mapping(addr)?;
    if m.is_executable() {
        return None;
    }
    let slice = core.read_virt(addr, 512)?;
    if let Some(nul) = slice.iter().position(|&b| b == 0) {
        let prefix = &slice[..nul];
        if !prefix.is_empty()
            && prefix
                .iter()
                .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
        {
            return Some((true, String::from_utf8_lossy(prefix).to_string()));
        }
    }
    // Fallback for unterminated Rust concatenated UTF-8 literals.
    let printable_len = slice
        .iter()
        .take_while(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\t'))
        .count();
    if printable_len >= 4 {
        let text = String::from_utf8_lossy(&slice[..printable_len.min(256)]).to_string();
        return Some((false, text));
    }
    None
}

struct LiftState<'a> {
    core: &'a ElfCore,
    ctx: &'a ElfAnalysisContext,
    fn_start: u64,
    fn_end: u64,
    rust_abi: bool,
    emit_text: bool,
    env: BTreeMap<CanonReg, Expr>,
    assigned: BTreeSet<CanonReg>,
    flags: Option<(String, Expr, Expr)>,
    literals: Vec<LiteralRef>,
    calls: Vec<CallSite>,
    slot_names: BTreeMap<i64, String>,
    rsp_delta: i64,
    rbp_delta: Option<i64>,
}

impl<'a> LiftState<'a> {
    fn slot_name(&mut self, rsp_off: i64) -> String {
        if let Some(name) = self.slot_names.get(&rsp_off) {
            return name.clone();
        }
        let name = if rsp_off >= 0 {
            format!("arg_{rsp_off:x}")
        } else {
            format!("local_{:x}", -rsp_off)
        };
        self.slot_names.insert(rsp_off, name.clone());
        name
    }

    fn read_reg(&self, reg: CanonReg) -> Expr {
        self.env
            .get(&reg)
            .cloned()
            .unwrap_or_else(|| Expr::atom(reg.name()))
    }

    fn set_reg(
        &mut self,
        reg: CanonReg,
        val: Expr,
        pc: u64,
        body_lines: &mut Vec<(String, Vec<u64>)>,
    ) {
        self.assigned.insert(reg.clone());
        if val.literal.is_none() && val.text.len() > MAX_INLINE_EXPR_LEN {
            if self.emit_text {
                body_lines.push((format!("{} = {};", reg.name(), val.text), vec![pc]));
            }
            self.env.insert(
                reg.clone(),
                Expr {
                    text: reg.name().to_string(),
                    value: val.value,
                    literal: None,
                    prec: 0,
                },
            );
        } else {
            self.env.insert(reg, val);
        }
    }

    fn clear_caller_saved(&mut self) {
        for r in [
            CanonReg::Rax,
            CanonReg::Rcx,
            CanonReg::Rdx,
            CanonReg::Rsi,
            CanonReg::Rdi,
            CanonReg::R8,
            CanonReg::R9,
            CanonReg::R10,
            CanonReg::R11,
        ] {
            self.env.remove(&r);
        }
        self.flags = None;
        self.assigned.clear();
    }

    fn eval_mem_addr(&mut self, insn: &Instruction, pc: u64) -> (Option<String>, Expr) {
        let base = insn.memory_base();
        let index = insn.memory_index();
        let scale = insn.memory_index_scale();
        let disp = insn.memory_displacement64() as i64;

        if base == Register::RIP {
            let va = insn.memory_displacement64();
            if let Some(sym) = self.ctx.resolve_call_target(va) {
                let clean = clean_symbol_display(&sym);
                return (Some(clean.clone()), Expr::atom(format!("&{clean}")));
            }
            if let Some((is_c, text)) = read_rodata_literal(self.core, va) {
                let kind = if is_c { "string" } else { "text" };
                self.literals.push(LiteralRef {
                    pc: format!("{pc:#x}"),
                    address: format!("{va:#x}"),
                    kind: kind.to_string(),
                    text: text.clone(),
                });
                let quoted = serde_json::to_string(&text).unwrap_or_else(|_| format!("{va:#x}"));
                let mut e = Expr::atom(quoted);
                e.value = Some(va as i64);
                if !is_c || self.rust_abi {
                    e.literal = Some(text);
                }
                return (None, e);
            }
            return (Some(format!("g_{va:x}")), Expr::atom(format!("&g_{va:x}")));
        }

        if let Some((CanonReg::Rsp, _, _)) = CanonReg::from_iced(base) {
            if index == Register::None {
                let off = self.rsp_delta + disp;
                let sname = self.slot_name(off);
                return (Some(sname.clone()), Expr::atom(format!("&{sname}")));
            }
        }
        if let (Some((CanonReg::Rbp, _, _)), Some(fp_d)) =
            (CanonReg::from_iced(base), self.rbp_delta)
        {
            if index == Register::None {
                let off = fp_d + disp;
                let sname = self.slot_name(off);
                return (Some(sname.clone()), Expr::atom(format!("&{sname}")));
            }
        }

        let mut expr = if let Some((breg, _, _)) = CanonReg::from_iced(base) {
            Some(self.read_reg(breg))
        } else {
            None
        };
        if let Some((ireg, _, _)) = CanonReg::from_iced(index) {
            let mut idx_e = self.read_reg(ireg);
            if scale > 1 {
                idx_e = Expr {
                    text: format!("{} * {scale}", idx_e.paren(2)),
                    value: None,
                    literal: None,
                    prec: 2,
                };
            }
            expr = Some(match expr {
                Some(b) => Expr {
                    text: format!("{} + {}", b.paren(3), idx_e.paren(3)),
                    value: None,
                    literal: None,
                    prec: 3,
                },
                None => idx_e,
            });
        }
        match expr {
            Some(b) if disp != 0 => {
                let op = if disp > 0 { '+' } else { '-' };
                let d_abs = disp.unsigned_abs();
                let d_txt = if d_abs <= 9 {
                    d_abs.to_string()
                } else {
                    format!("{d_abs:#x}")
                };
                (
                    None,
                    Expr {
                        text: format!("{} {op} {d_txt}", b.paren(3)),
                        value: b.value.map(|v| v.wrapping_add(disp)),
                        literal: None,
                        prec: 3,
                    },
                )
            }
            Some(b) => (None, b),
            None => (None, Expr::imm(disp)),
        }
    }

    fn eval_op(&mut self, insn: &Instruction, op_idx: u32, pc: u64) -> Expr {
        match insn.op_kind(op_idx) {
            OpKind::Register => {
                let r = insn.op_register(op_idx);
                if let Some((creg, _bits, _)) = CanonReg::from_iced(r) {
                    self.read_reg(creg)
                } else {
                    Expr::atom(format!("{r:?}").to_lowercase())
                }
            }
            OpKind::Immediate8 => Expr::imm(insn.immediate8() as i64),
            OpKind::Immediate8_2nd => Expr::imm(insn.immediate8_2nd() as i64),
            OpKind::Immediate16 => Expr::imm(insn.immediate16() as i64),
            OpKind::Immediate32 => Expr::imm(insn.immediate32() as i32 as i64),
            OpKind::Immediate64 => Expr::imm(insn.immediate64() as i64),
            OpKind::Immediate8to16 => Expr::imm(insn.immediate8to16() as i64),
            OpKind::Immediate8to32 => Expr::imm(insn.immediate8to32() as i64),
            OpKind::Immediate8to64 => Expr::imm(insn.immediate8to64()),
            OpKind::Immediate32to64 => Expr::imm(insn.immediate32to64()),
            OpKind::Memory => {
                let (named, addr_e) = self.eval_mem_addr(insn, pc);
                if let Some(slot) = named {
                    Expr::atom(slot)
                } else {
                    Expr {
                        text: format!("*({})", addr_e.text),
                        value: None,
                        literal: None,
                        prec: 1,
                    }
                }
            }
            _ => Expr::atom("0"),
        }
    }

    fn format_args(&self, reg_order: &[CanonReg]) -> Vec<String> {
        let mut count = 0usize;
        for (idx, r) in reg_order.iter().enumerate() {
            if self.assigned.contains(r) {
                count = idx + 1;
            }
        }
        let exprs: Vec<Expr> = reg_order[..count]
            .iter()
            .map(|r| self.read_reg(r.clone()))
            .collect();
        let mut out = Vec::with_capacity(exprs.len());
        for (i, e) in exprs.iter().enumerate() {
            if let Some(ref lit) = e.literal {
                if let Some(len) = exprs.get(i + 1).and_then(|n| n.value) {
                    if len > 0 && (len as usize) <= lit.len() {
                        let sub = &lit[..len as usize];
                        out.push(serde_json::to_string(sub).unwrap_or_else(|_| e.text.clone()));
                        continue;
                    }
                }
            }
            out.push(e.text.clone());
        }
        out
    }

    fn emit_call(&mut self, insn: &Instruction, lines: &mut Vec<(String, Vec<u64>)>, tail: bool) {
        let pc = insn.ip();
        let (target_hex, target_name) =
            resolve_insn_target(self.ctx, insn, self.fn_start, self.fn_end);
        let callee = if let Some(ref name) = target_name {
            name.clone()
        } else if let Some(ref t) = target_hex {
            let trimmed = t.trim_start_matches("0x");
            format!("fn_{trimmed}")
        } else {
            let e = self.eval_op(insn, 0, pc);
            format!("(*{})", e.text)
        };

        let sysv = [
            CanonReg::Rdi,
            CanonReg::Rsi,
            CanonReg::Rdx,
            CanonReg::Rcx,
            CanonReg::R8,
            CanonReg::R9,
        ];
        let args = self.format_args(&sysv);
        let call_str = self.emit_text.then(|| format!("{callee}({})", args.join(", ")));
        self.calls.push(CallSite {
            pc: format!("{pc:#x}"),
            caller: format!("{:#x}", self.fn_start),
            target: target_hex,
            target_name,
            args,
            tail,
        });
        if let Some(call_str) = call_str {
            if tail {
                lines.push((format!("return {call_str};"), vec![pc]));
            } else {
                lines.push((format!("rax = {call_str};"), vec![pc]));
            }
        }
        self.clear_caller_saved();
    }
}

#[allow(clippy::too_many_arguments)]
fn lift_and_render(
    core: &ElfCore,
    ctx: &ElfAnalysisContext,
    fn_start: u64,
    fn_end: u64,
    display_name: &str,
    insns: &[Instruction],
    blocks: &[CfgBlock],
    rust_abi: bool,
    emit_text: bool,
) -> (Option<PseudocodeOutput>, Vec<CallSite>, Vec<LiteralRef>) {
    let mut state = LiftState {
        core,
        ctx,
        fn_start,
        fn_end,
        rust_abi,
        emit_text,
        env: BTreeMap::new(),
        assigned: BTreeSet::new(),
        flags: None,
        literals: Vec::new(),
        calls: Vec::new(),
        slot_names: BTreeMap::new(),
        rsp_delta: 0,
        rbp_delta: None,
    };

    let block_starts: HashSet<u64> = blocks
        .iter()
        .filter_map(|b| u64::from_str_radix(b.start.trim_start_matches("0x"), 16).ok())
        .collect();

    let mut body_lines: Vec<(String, Vec<u64>)> = Vec::new();
    for (idx, insn) in insns.iter().enumerate() {
        let pc = insn.ip();
        if idx > 0 && block_starts.contains(&pc) {
            if emit_text { body_lines.push((format!("loc_{pc:x}:"), vec![pc])); }
            state.env.clear();
            state.assigned.clear();
        }

        match insn.flow_control() {
            FlowControl::Call => {
                state.emit_call(insn, &mut body_lines, false);
                continue;
            }
            FlowControl::Return => {
                let rv = state.read_reg(CanonReg::Rax);
                if emit_text { body_lines.push((format!("return {};", rv.text), vec![pc])); }
                continue;
            }
            FlowControl::UnconditionalBranch => {
                if matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    let t = insn.near_branch_target();
                    if t < fn_start || t >= fn_end {
                        state.emit_call(insn, &mut body_lines, true);
                    } else {
                        if emit_text { body_lines.push((format!("goto loc_{t:x};"), vec![pc])); }
                    }
                } else {
                    let e = state.eval_op(insn, 0, pc);
                    if emit_text { body_lines.push((format!("goto *{};", e.text), vec![pc])); }
                }
                continue;
            }
            FlowControl::ConditionalBranch => {
                let cond = format_condition(insn.mnemonic(), &state.flags);
                let t = insn.near_branch_target();
                if matches!(
                    insn.op0_kind(),
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                ) {
                    if emit_text { body_lines.push((format!("if ({cond}) goto loc_{t:x};"), vec![pc])); }
                }
                continue;
            }
            FlowControl::Exception => {
                if emit_text { body_lines.push((format!("trap(); // {:?}", insn.mnemonic()), vec![pc])); }
                continue;
            }
            _ => {}
        }

        if insn.mnemonic() == Mnemonic::Syscall {
            let nr = state.read_reg(CanonReg::Rax).value.unwrap_or(-1);
            let sname = syscall_name(nr);
            let sys_args = [
                CanonReg::Rdi,
                CanonReg::Rsi,
                CanonReg::Rdx,
                CanonReg::R10,
                CanonReg::R8,
                CanonReg::R9,
            ];
            let args = state.format_args(&sys_args);
            if emit_text { body_lines.push((
                format!("rax = syscall_{sname}({});", args.join(", ")),
                vec![pc],
            )); }
            state.clear_caller_saved();
            continue;
        }

        match insn.mnemonic() {
            Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 => {}
            Mnemonic::Push => {
                state.rsp_delta -= 8;
            }
            Mnemonic::Pop => {
                state.rsp_delta += 8;
            }
            Mnemonic::Sub
                if insn.op0_kind() == OpKind::Register && insn.op0_register() == Register::RSP =>
            {
                let v = state.eval_op(insn, 1, pc).value.unwrap_or(0);
                state.rsp_delta -= v;
            }
            Mnemonic::Add
                if insn.op0_kind() == OpKind::Register && insn.op0_register() == Register::RSP =>
            {
                let v = state.eval_op(insn, 1, pc).value.unwrap_or(0);
                state.rsp_delta += v;
            }
            Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register {
                    let dst = insn.op0_register();
                    let src = insn.op1_register();
                    if dst == Register::RBP && src == Register::RSP {
                        state.rbp_delta = Some(state.rsp_delta);
                        continue;
                    }
                    if let Some((dreg, _, _)) = CanonReg::from_iced(dst) {
                        let sval = state.eval_op(insn, 1, pc);
                        state.set_reg(dreg, sval, pc, &mut body_lines);
                    }
                } else if insn.op0_kind() == OpKind::Register {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        let sval = state.eval_op(insn, 1, pc);
                        state.set_reg(dreg, sval, pc, &mut body_lines);
                    }
                } else if insn.op0_kind() == OpKind::Memory {
                    let (slot, addr_e) = state.eval_mem_addr(insn, pc);
                    let rhs = state.eval_op(insn, 1, pc);
                    if let Some(s) = slot {
                        if emit_text { body_lines.push((format!("{s} = {};", rhs.text), vec![pc])); }
                    } else {
                        if emit_text { body_lines.push((format!("*({}) = {};", addr_e.text, rhs.text), vec![pc])); }
                    }
                }
            }
            Mnemonic::Lea => {
                if insn.op0_kind() == OpKind::Register {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        if dreg != CanonReg::Rsp {
                            let (_, addr_e) = state.eval_mem_addr(insn, pc);
                            state.set_reg(dreg, addr_e, pc, &mut body_lines);
                        }
                    }
                }
            }
            Mnemonic::Xor => {
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && insn.op0_register() == insn.op1_register()
                {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        state.set_reg(dreg, Expr::imm(0), pc, &mut body_lines);
                    }
                } else if insn.op0_kind() == OpKind::Register {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        let a = state.read_reg(dreg.clone());
                        let b = state.eval_op(insn, 1, pc);
                        state.set_reg(
                            dreg,
                            Expr {
                                text: format!("{} ^ {}", a.paren(6), b.paren(6)),
                                value: a.value.zip(b.value).map(|(x, y)| x ^ y),
                                literal: None,
                                prec: 6,
                            },
                            pc,
                            &mut body_lines,
                        );
                    }
                }
            }
            Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Imul => {
                if insn.op0_kind() == OpKind::Register && insn.op_count() >= 2 {
                    if let Some((dreg, _, _)) = CanonReg::from_iced(insn.op0_register()) {
                        let op_sym = match insn.mnemonic() {
                            Mnemonic::Add => "+",
                            Mnemonic::Sub => "-",
                            Mnemonic::And => "&",
                            Mnemonic::Or => "|",
                            _ => "*",
                        };
                        let a = if insn.op_count() == 3 {
                            state.eval_op(insn, 1, pc)
                        } else {
                            state.read_reg(dreg.clone())
                        };
                        let b = state.eval_op(insn, insn.op_count() - 1, pc);
                        let combined_val = match insn.mnemonic() {
                            Mnemonic::Add => a.value.zip(b.value).map(|(x, y)| x.wrapping_add(y)),
                            Mnemonic::Sub => a.value.zip(b.value).map(|(x, y)| x.wrapping_sub(y)),
                            _ => None,
                        };
                        state.set_reg(
                            dreg,
                            Expr {
                                text: format!("{} {op_sym} {}", a.paren(3), b.paren(3)),
                                value: combined_val,
                                literal: None,
                                prec: 3,
                            },
                            pc,
                            &mut body_lines,
                        );
                    }
                }
            }
            Mnemonic::Cmp => {
                let a = state.eval_op(insn, 0, pc);
                let b = state.eval_op(insn, 1, pc);
                state.flags = Some(("cmp".to_string(), a, b));
            }
            Mnemonic::Test => {
                let a = state.eval_op(insn, 0, pc);
                let b = state.eval_op(insn, 1, pc);
                state.flags = Some(("test".to_string(), a, b));
            }
            _ => {}
        }
    }

    if !emit_text {
        return (None, state.calls, state.literals);
    }
    let mut lines = Vec::new();
    let mut line_map = Vec::new();
    lines.push(format!("{display_name}() {{"));
    line_map.push(serde_json::json!({ "line": lines.len(), "pcs": [format!("{fn_start:#x}")] }));
    if !state.slot_names.is_empty() {
        let slots: Vec<String> = state.slot_names.values().cloned().collect();
        lines.push(format!("    // locals: {}", slots.join(", ")));
        line_map.push(serde_json::json!({ "line": lines.len(), "pcs": [] }));
    }
    for (stmt, pcs) in body_lines {
        if stmt.ends_with(':') {
            lines.push(stmt);
        } else {
            lines.push(format!("    {stmt}"));
        }
        let hex_pcs: Vec<String> = pcs.into_iter().map(|p| format!("{p:#x}")).collect();
        line_map.push(serde_json::json!({ "line": lines.len(), "pcs": hex_pcs }));
    }
    lines.push("}".to_string());
    line_map.push(serde_json::json!({ "line": lines.len(), "pcs": [] }));

    let pseudo = PseudocodeOutput {
        text: lines.join("\n"),
        line_map,
        mode: "structured".to_string(),
        complete: true,
        issues: Vec::new(),
    };
    (Some(pseudo), state.calls, state.literals)
}

fn format_condition(m: Mnemonic, flags: &Option<(String, Expr, Expr)>) -> String {
    let op = match m {
        Mnemonic::Je => "==",
        Mnemonic::Jne => "!=",
        Mnemonic::Jl | Mnemonic::Jb => "<",
        Mnemonic::Jle | Mnemonic::Jbe => "<=",
        Mnemonic::Jg | Mnemonic::Ja => ">",
        Mnemonic::Jge | Mnemonic::Jae => ">=",
        Mnemonic::Js => "< 0",
        Mnemonic::Jns => ">= 0",
        _ => "cond",
    };
    if let Some((kind, a, b)) = flags {
        if kind == "cmp" {
            return format!("{} {op} {}", a.text, b.text);
        } else if kind == "test" {
            if a.text == b.text {
                return format!("{} {op} 0", a.text);
            }
            return format!("({} & {}) {op} 0", a.text, b.text);
        }
    }
    format!("flag_{op}")
}
