use anyhow::{bail, Context, Result};
use memmap2::{Mmap, MmapOptions};
use serde::Deserialize;
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PtLoadSegment {
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_flags: u32,
}

#[derive(Debug, Clone)]
pub struct MappedFileEntry {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub path: String,
}

#[derive(Debug, Clone, Default)]
pub struct PrStatus {
    pub pid: i32,
    pub sig: i32,
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PrPsInfo {
    pub pid: i32,
    pub ppid: i32,
    pub fname: String,
    pub psargs: String,
}

#[derive(Debug, Clone)]
pub struct MappingInfo {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub flags: u32,
    pub path: String,
}

impl MappingInfo {
    pub fn is_readable(&self) -> bool {
        self.flags & 4 != 0
    }

    pub fn is_writable(&self) -> bool {
        self.flags & 2 != 0
    }

    pub fn is_executable(&self) -> bool {
        self.flags & 1 != 0
    }
}

pub struct ElfCore {
    pub path: PathBuf,
    pub map: Mmap,
    pub segments: Vec<PtLoadSegment>,
    pub prstatus: Vec<PrStatus>,
    pub prpsinfo: Option<PrPsInfo>,
    pub mapped_files: Vec<MappedFileEntry>,
    pub mappings: Vec<MappingInfo>,
    pub auxv: Vec<(u64, u64)>,
}

impl ElfCore {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_mappings(path, &[])
    }

    pub fn open_with_mappings(path: &Path, manifest_mappings: &[MappingInfo]) -> Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("Failed to open ELF core: {}", path.display()))?;
        let map = unsafe { MmapOptions::new().map(&file) }
            .with_context(|| format!("Failed to mmap ELF core: {}", path.display()))?;
        if map.len() < 64 || &map[0..4] != b"\x7fELF" {
            bail!("Not a valid ELF64 file: {}", path.display());
        }
        if map[4] != 2 || map[5] != 1 {
            bail!("Expected ELF64 little-endian: {}", path.display());
        }

        let e_phoff = read_u64_le(&map, 32)? as usize;
        let e_phentsize = read_u16_le(&map, 54)? as usize;
        let e_phnum = read_u16_le(&map, 56)? as usize;

        let mut segments = Vec::new();
        let mut prstatus = Vec::new();
        let mut prpsinfo = None;
        let mut mapped_files = Vec::new();
        let mut auxv = Vec::new();

        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            if off + 56 > map.len() {
                break;
            }
            let p_type = read_u32_le(&map, off)?;
            let p_flags = read_u32_le(&map, off + 4)?;
            let p_offset = read_u64_le(&map, off + 8)?;
            let p_vaddr = read_u64_le(&map, off + 16)?;
            let p_filesz = read_u64_le(&map, off + 32)?;
            let p_memsz = read_u64_le(&map, off + 40)?;

            if p_type == 1 && p_filesz > 0 {
                // PT_LOAD
                segments.push(PtLoadSegment {
                    p_offset,
                    p_vaddr,
                    p_filesz,
                    p_memsz,
                    p_flags,
                });
            } else if p_type == 4 && p_filesz > 0 {
                // PT_NOTE
                let note_start = p_offset as usize;
                let note_end = (p_offset + p_filesz) as usize;
                if note_end <= map.len() {
                    Self::parse_notes(
                        &map[note_start..note_end],
                        &mut prstatus,
                        &mut prpsinfo,
                        &mut mapped_files,
                        &mut auxv,
                    );
                }
            }
        }

        segments.sort_by_key(|s| s.p_vaddr);
        let mappings = Self::build_mappings(
            &segments,
            &mapped_files,
            &prstatus,
            &auxv,
            manifest_mappings,
        );

        Ok(Self {
            path: path.to_path_buf(),
            map,
            segments,
            prstatus,
            prpsinfo,
            mapped_files,
            mappings,
            auxv,
        })
    }

    fn build_mappings(
        segments: &[PtLoadSegment],
        mapped_files: &[MappedFileEntry],
        prstatus: &[PrStatus],
        auxv: &[(u64, u64)],
        manifest_mappings: &[MappingInfo],
    ) -> Vec<MappingInfo> {
        let main_path = mapped_files.first().map(|m| m.path.as_str()).unwrap_or("");
        let mut main_end = 0u64;
        for m in mapped_files {
            if !main_path.is_empty() && m.path == main_path && m.end > main_end {
                main_end = m.end;
            }
        }
        let at_entry = auxv
            .iter()
            .find(|&&(k, _)| k == 9)
            .map(|&(_, v)| v)
            .unwrap_or(0);
        let heap_base_hint = main_end.max(at_entry);
        let at_execfn = auxv
            .iter()
            .find(|&&(k, _)| k == 31)
            .map(|&(_, v)| v)
            .unwrap_or(0);
        let has_explicit_heap = mapped_files.iter().any(|m| m.path == "[heap]")
            || manifest_mappings.iter().any(|m| m.path == "[heap]");
        let has_explicit_stack = mapped_files.iter().any(|m| m.path == "[stack]")
            || manifest_mappings.iter().any(|m| m.path == "[stack]");
        let first_high_lib = mapped_files
            .iter()
            .map(|m| m.start)
            .filter(|&s| s >= 0x4000_0000_0000)
            .min()
            .unwrap_or(0x7000_0000_0000);

        let mut out = Vec::with_capacity(segments.len());
        let mut assigned_heap = has_explicit_heap;

        for seg in segments {
            let s_start = seg.p_vaddr;
            let s_end = seg.p_vaddr.saturating_add(seg.p_memsz.max(seg.p_filesz));
            if s_end <= s_start {
                continue;
            }
            let overlapping: Vec<&MappedFileEntry> = mapped_files
                .iter()
                .filter(|m| m.start < s_end && m.end > s_start)
                .collect();

            if !overlapping.is_empty() {
                for m in overlapping {
                    let ov_start = s_start.max(m.start);
                    let ov_end = s_end.min(m.end);
                    if ov_end > ov_start {
                        out.push(MappingInfo {
                            start: ov_start,
                            end: ov_end,
                            file_offset: m.file_offset + (ov_start - m.start),
                            flags: seg.p_flags,
                            path: m.path.clone(),
                        });
                    }
                }
            } else {
                let mf_overlaps: Vec<&MappingInfo> = manifest_mappings
                    .iter()
                    .filter(|mm| mm.start < s_end && mm.end > s_start)
                    .collect();
                if !mf_overlaps.is_empty() {
                    for mm in mf_overlaps {
                        let ov_start = s_start.max(mm.start);
                        let ov_end = s_end.min(mm.end);
                        if ov_end > ov_start {
                            let path = if mm.path.is_empty() {
                                "[anon]".to_string()
                            } else {
                                mm.path.clone()
                            };
                            if path == "[heap]" {
                                assigned_heap = true;
                            }
                            out.push(MappingInfo {
                                start: ov_start,
                                end: ov_end,
                                file_offset: seg.p_offset + (ov_start - s_start),
                                flags: seg.p_flags,
                                path,
                            });
                        }
                    }
                    continue;
                }

                let is_rw_noexec = (seg.p_flags & 6) == 6 && (seg.p_flags & 1) == 0;
                let has_stack_anchor = (!has_explicit_stack && is_rw_noexec)
                    && ((at_execfn >= s_start && at_execfn < s_end)
                        || prstatus
                            .iter()
                            .any(|pr| pr.rsp >= s_start && pr.rsp < s_end));
                let is_heap = !assigned_heap
                    && !has_stack_anchor
                    && is_rw_noexec
                    && heap_base_hint > 0
                    && s_start >= heap_base_hint
                    && s_start < heap_base_hint.saturating_add(0x1_0000_0000)
                    && s_start < first_high_lib
                    && (s_end - s_start) >= 0x1000;
                let path = if has_stack_anchor {
                    "[stack]".to_string()
                } else if is_heap {
                    assigned_heap = true;
                    "[heap]".to_string()
                } else {
                    "[anon]".to_string()
                };
                out.push(MappingInfo {
                    start: s_start,
                    end: s_end,
                    file_offset: seg.p_offset,
                    flags: seg.p_flags,
                    path,
                });
            }
        }
        out.sort_by_key(|m| m.start);
        out
    }

    fn parse_notes(
        data: &[u8],
        prstatus: &mut Vec<PrStatus>,
        prpsinfo: &mut Option<PrPsInfo>,
        mapped_files: &mut Vec<MappedFileEntry>,
        auxv: &mut Vec<(u64, u64)>,
    ) {
        let mut pos = 0usize;
        while pos + 12 <= data.len() {
            let namesz = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
            let descsz = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let ntype = u32::from_le_bytes(data[pos + 8..pos + 12].try_into().unwrap());
            pos += 12;
            let name_aligned = (namesz + 3) & !3;
            let desc_aligned = (descsz + 3) & !3;
            if pos + name_aligned + desc_aligned > data.len() {
                break;
            }
            let name = &data[pos..pos + namesz.saturating_sub(1)];
            let desc = &data[pos + name_aligned..pos + name_aligned + descsz];
            pos += name_aligned + desc_aligned;

            if name == b"CORE" || name == b"LINUX" {
                match ntype {
                    1 if desc.len() >= 336 => {
                        // NT_PRSTATUS (x86_64)
                        let sig = i32::from_le_bytes(desc[12..16].try_into().unwrap());
                        let pid = i32::from_le_bytes(desc[32..36].try_into().unwrap());
                        let regs_off = 112;
                        let r = |idx: usize| -> u64 {
                            let o = regs_off + idx * 8;
                            u64::from_le_bytes(desc[o..o + 8].try_into().unwrap())
                        };
                        prstatus.push(PrStatus {
                            pid,
                            sig,
                            r15: r(0),
                            r14: r(1),
                            r13: r(2),
                            r12: r(3),
                            rbp: r(4),
                            rbx: r(5),
                            r11: r(6),
                            r10: r(7),
                            r9: r(8),
                            r8: r(9),
                            rax: r(10),
                            rcx: r(11),
                            rdx: r(12),
                            rsi: r(13),
                            rdi: r(14),
                            orig_rax: r(15),
                            rip: r(16),
                            cs: r(17),
                            eflags: r(18),
                            rsp: r(19),
                            ss: r(20),
                            fs_base: r(21),
                            gs_base: r(22),
                        });
                    }
                    3 if desc.len() >= 136 => {
                        // NT_PRPSINFO (x86_64)
                        let pid = i32::from_le_bytes(desc[24..28].try_into().unwrap());
                        let ppid = i32::from_le_bytes(desc[28..32].try_into().unwrap());
                        let fname_raw = &desc[40..56];
                        let psargs_raw = &desc[56..136];
                        let fname = String::from_utf8_lossy(
                            fname_raw.split(|&b| b == 0).next().unwrap_or(&[]),
                        )
                        .into_owned();
                        let psargs = String::from_utf8_lossy(
                            psargs_raw.split(|&b| b == 0).next().unwrap_or(&[]),
                        )
                        .into_owned();
                        *prpsinfo = Some(PrPsInfo {
                            pid,
                            ppid,
                            fname,
                            psargs,
                        });
                    }
                    6 => {
                        // NT_AUXV
                        for chunk in desc.chunks_exact(16) {
                            let a = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                            let b = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                            if a == 0 {
                                break;
                            }
                            auxv.push((a, b));
                        }
                    }
                    0x46494c45 if desc.len() >= 16 => {
                        // NT_FILE ("FILE")
                        let count = u64::from_le_bytes(desc[0..8].try_into().unwrap()) as usize;
                        let page_size = u64::from_le_bytes(desc[8..16].try_into().unwrap());
                        let table_end = 16 + count * 24;
                        if table_end <= desc.len() {
                            let mut str_pos = table_end;
                            for i in 0..count {
                                let o = 16 + i * 24;
                                let start = u64::from_le_bytes(desc[o..o + 8].try_into().unwrap());
                                let end =
                                    u64::from_le_bytes(desc[o + 8..o + 16].try_into().unwrap());
                                let file_off =
                                    u64::from_le_bytes(desc[o + 16..o + 24].try_into().unwrap())
                                        * page_size;
                                let nul = desc[str_pos..]
                                    .iter()
                                    .position(|&b| b == 0)
                                    .unwrap_or(desc.len() - str_pos);
                                let path = String::from_utf8_lossy(&desc[str_pos..str_pos + nul])
                                    .into_owned();
                                str_pos += nul + 1;
                                mapped_files.push(MappedFileEntry {
                                    start,
                                    end,
                                    file_offset: file_off,
                                    path,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    #[inline]
    pub fn slice_virt(&self, va: u64, size: usize) -> Option<&[u8]> {
        let end = va.checked_add(size as u64)?;
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx > 0 {
            let seg = &self.segments[idx - 1];
            let seg_end = seg.p_vaddr + seg.p_filesz;
            if va >= seg.p_vaddr && end <= seg_end {
                let off = (seg.p_offset + (va - seg.p_vaddr)) as usize;
                return self.map.get(off..off + size);
            }
        }
        None
    }

    pub fn read_virt(&self, va: u64, size: usize) -> Option<Vec<u8>> {
        if size == 0 {
            return Some(Vec::new());
        }
        if let Some(s) = self.slice_virt(va, size) {
            return Some(s.to_vec());
        }
        // Multi-segment contiguous read
        let end = va.checked_add(size as u64)?;
        let mut cur = va;
        let mut out = Vec::with_capacity(size);
        while cur < end {
            let idx = self.segments.partition_point(|s| s.p_vaddr <= cur);
            if idx == 0 {
                return None;
            }
            let seg = &self.segments[idx - 1];
            let seg_end = seg.p_vaddr + seg.p_filesz;
            if cur < seg.p_vaddr || cur >= seg_end {
                return None;
            }
            let stop = end.min(seg_end);
            let len = (stop - cur) as usize;
            let off = (seg.p_offset + (cur - seg.p_vaddr)) as usize;
            let slice = self.map.get(off..off + len)?;
            out.extend_from_slice(slice);
            cur = stop;
        }
        Some(out)
    }

    pub fn pieces(&self, start: u64, end: u64) -> Vec<(u64, &[u8])> {
        let mut out = Vec::new();
        if start >= end {
            return out;
        }
        let mut idx = self
            .segments
            .partition_point(|s| s.p_vaddr + s.p_filesz <= start);
        while idx < self.segments.len() {
            let seg = &self.segments[idx];
            if seg.p_vaddr >= end {
                break;
            }
            let seg_end = seg.p_vaddr + seg.p_filesz;
            let lo = start.max(seg.p_vaddr);
            let hi = end.min(seg_end);
            if lo < hi {
                let off = (seg.p_offset + (lo - seg.p_vaddr)) as usize;
                let len = (hi - lo) as usize;
                if let Some(slice) = self.map.get(off..off + len) {
                    out.push((lo, slice));
                }
            }
            idx += 1;
        }
        out
    }

    pub fn auxv_value(&self, tag: u64) -> Option<u64> {
        self.auxv.iter().find(|&&(k, _)| k == tag).map(|&(_, v)| v)
    }

    pub fn segment_at(&self, va: u64) -> Option<&PtLoadSegment> {
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx > 0 {
            let seg = &self.segments[idx - 1];
            if va >= seg.p_vaddr && va < seg.p_vaddr + seg.p_memsz {
                return Some(seg);
            }
        }
        None
    }

    pub fn find_mapping(&self, va: u64) -> Option<&MappingInfo> {
        let idx = self.mappings.partition_point(|m| m.start <= va);
        if idx > 0 {
            let m = &self.mappings[idx - 1];
            if va >= m.start && va < m.end {
                return Some(m);
            }
        }
        None
    }

    pub fn has_heap_mapping(&self) -> bool {
        if self.mappings.iter().any(|m| m.path == "[heap]")
            || self.mapped_files.iter().any(|m| m.path == "[heap]")
        {
            return true;
        }
        // Fallback: check anonymous RW VMA directly above the main executable image
        let main_path = self.main_image_path().unwrap_or("");
        let mut main_end = 0u64;
        for m in &self.mapped_files {
            if m.path == main_path && m.end > main_end {
                main_end = m.end;
            }
        }
        let Some(at_entry) = self.auxv_value(9) else {
            return false;
        };
        let base_hint = main_end.max(at_entry);
        let mapped_set = |start: u64, end: u64| {
            self.mapped_files
                .iter()
                .any(|m| m.start < end && m.end > start)
        };
        for seg in &self.segments {
            if seg.p_flags & 2 != 0
                && seg.p_flags & 1 == 0
                && seg.p_vaddr >= base_hint
                && seg.p_vaddr < base_hint.saturating_add(0x1_0000_0000)
                && seg.p_memsz >= 0x21000
                && !mapped_set(seg.p_vaddr, seg.p_vaddr + seg.p_memsz)
            {
                return true;
            }
        }
        false
    }

    pub fn coverage_summary(&self) -> (u64, u64, usize) {
        let mut total_memsz = 0u64;
        let mut captured_filesz = 0u64;
        let mut excluded_segments = 0usize;
        for s in &self.segments {
            total_memsz += s.p_memsz;
            captured_filesz += s.p_filesz.min(s.p_memsz);
            if s.p_memsz > 0 && s.p_filesz < s.p_memsz {
                excluded_segments += 1;
            }
        }
        (total_memsz, captured_filesz, excluded_segments)
    }

    #[inline]
    pub fn read_u64(&self, va: u64) -> Option<u64> {
        let s = self.slice_virt(va, 8)?;
        Some(u64::from_le_bytes(s.try_into().unwrap()))
    }

    #[inline]
    pub fn read_u32(&self, va: u64) -> Option<u32> {
        let s = self.slice_virt(va, 4)?;
        Some(u32::from_le_bytes(s.try_into().unwrap()))
    }

    pub fn read_cstring(&self, va: u64, max_len: usize) -> Option<String> {
        let idx = self.segments.partition_point(|s| s.p_vaddr <= va);
        if idx == 0 {
            return None;
        }
        let seg = &self.segments[idx - 1];
        let seg_end = seg.p_vaddr + seg.p_filesz;
        if va < seg.p_vaddr || va >= seg_end {
            return None;
        }
        let off = (seg.p_offset + (va - seg.p_vaddr)) as usize;
        let avail = ((seg_end - va) as usize).min(max_len);
        let slice = self.map.get(off..off + avail)?;
        let nul = slice.iter().position(|&b| b == 0).unwrap_or(avail);
        Some(String::from_utf8_lossy(&slice[..nul]).into_owned())
    }

    pub fn main_image_path(&self) -> Option<&str> {
        self.mapped_files.first().map(|m| m.path.as_str())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PodManifestProcess {
    pub pid: i64,
    #[serde(default)]
    pub starttime: i64,
    #[serde(default)]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub core: Option<String>,
    #[serde(default)]
    pub core_file: Option<String>,
    #[serde(default)]
    pub pod_uid: Option<String>,
    #[serde(default)]
    pub pod_name: Option<String>,
    #[serde(default)]
    pub pod_namespace: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PodTarget {
    pub target_id: String,
    pub host_pid: i64,
    pub starttime_ticks: i64,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub cgroup: Option<String>,
    pub executable: Option<String>,
    pub args: Vec<String>,
    pub capture_status: String,
    pub core_sha256: Option<String>,
    pub begin_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub core_path: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest_mappings: Vec<MappingInfo>,
}

#[derive(Debug, Clone)]
pub struct PodManifestLoaded {
    pub manifest_path: PathBuf,
    pub manifest_sha256: String,
    pub schema: Option<u64>,
    pub node: Option<String>,
    pub boot_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub begin_ns: Option<i64>,
    pub end_ns: Option<i64>,
    pub status: Option<String>,
    pub targets: Vec<PodTarget>,
    pub warnings: Vec<String>,
}

pub fn load_pod_manifest(manifest_path: &Path) -> Result<Vec<PodTarget>> {
    load_pod_manifest_with_verify(manifest_path, false)
}

pub fn load_pod_manifest_with_verify(
    manifest_path: &Path,
    verify_hashes: bool,
) -> Result<Vec<PodTarget>> {
    Ok(load_pod_manifest_detailed(manifest_path, &[], verify_hashes)?.targets)
}

pub fn load_pod_manifest_detailed(
    manifest_path: &Path,
    core_dirs: &[PathBuf],
    verify_hashes: bool,
) -> Result<PodManifestLoaded> {
    let abs = manifest_path
        .canonicalize()
        .with_context(|| format!("Failed to locate pod manifest {}", manifest_path.display()))?;
    let dir = abs.parent().context("Invalid pod manifest path")?;
    let manifest_sha256 = crate::capture::sha256_file(&abs)?;
    let raw = std::fs::read(&abs)?;
    let v: serde_json::Value = serde_json::from_slice(&raw)?;

    let schema = v.get("schema").and_then(|x| x.as_u64());
    let is_schema2 = v.get("tool").and_then(|x| x.as_str()) == Some("PodDump") && schema == Some(2);
    let top_node = v.get("node").and_then(|x| x.as_str()).map(String::from);
    let top_boot_id = v.get("boot_id").and_then(|x| x.as_str()).map(String::from);
    let top_pod_uid = v
        .get("pod_uid")
        .and_then(|x| x.as_str())
        .map(String::from)
        .or_else(|| {
            v.get("cgroup_root")
                .and_then(|x| x.as_str())
                .and_then(extract_pod_uid_from_cgroup)
        });
    let top_pod_name = v.get("pod_name").and_then(|x| x.as_str()).map(String::from);
    let top_pod_namespace = v
        .get("pod_namespace")
        .and_then(|x| x.as_str())
        .map(String::from);
    let top_begin_ns = v.get("begin_ns").and_then(|x| x.as_i64());
    let top_end_ns = v.get("end_ns").and_then(|x| x.as_i64());
    let top_status = v.get("status").and_then(|x| x.as_str()).map(String::from);

    let mut search_dirs: Vec<PathBuf> = Vec::with_capacity(1 + core_dirs.len());
    search_dirs.push(dir.to_path_buf());
    for d in core_dirs {
        if !search_dirs.iter().any(|existing| existing == d) {
            search_dirs.push(d.clone());
        }
    }

    let mut targets = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_identities: std::collections::HashMap<(i64, i64), Option<String>> =
        std::collections::HashMap::new();

    let mut collect_list = |procs: &[serde_json::Value]| -> Result<()> {
        for p in procs {
            let ident = p.get("identity");
            let details = p.get("details");

            let pid = match ident
                .and_then(|i| i.get("pid"))
                .or_else(|| p.get("pid"))
                .and_then(|x| x.as_i64())
            {
                Some(pid) => pid,
                None => continue,
            };
            let starttime = ident
                .and_then(|i| i.get("starttime").or_else(|| i.get("starttime_ticks")))
                .or_else(|| p.get("starttime").or_else(|| p.get("starttime_ticks")))
                .and_then(|x| x.as_i64())
                .unwrap_or(0);
            let target_id = format!("{pid}:{starttime}");

            let core_name_opt = p
                .get("file")
                .or_else(|| p.get("partial_file"))
                .or_else(|| p.get("core"))
                .or_else(|| p.get("core_file"))
                .and_then(|x| x.as_str())
                .map(String::from);

            if let Some(prev_file) = seen_identities.get(&(pid, starttime)) {
                if is_schema2 && *prev_file != core_name_opt {
                    bail!(
                        "Duplicate process identity {target_id} in pod manifest {}",
                        abs.display()
                    );
                }
                continue;
            }
            seen_identities.insert((pid, starttime), core_name_opt.clone());

            let capture_status = p
                .get("status")
                .or_else(|| p.get("capture_status"))
                .and_then(|x| x.as_str())
                .unwrap_or(if is_schema2 { "unknown" } else { "captured" })
                .to_string();

            if is_schema2 && capture_status != "complete" && capture_status != "partial" {
                warnings.push(format!(
                    "Target {target_id} has non-captured PodDump status '{capture_status}'; skipped"
                ));
                continue;
            }

            let core_name = match core_name_opt {
                Some(name) if !name.is_empty() => name,
                _ if !is_schema2 => format!("{pid}_{starttime}.core"),
                _ => {
                    if capture_status == "complete" {
                        bail!("Missing core file field for complete target {target_id}");
                    }
                    warnings.push(format!(
                        "Missing core file field for target {target_id}; skipped"
                    ));
                    continue;
                }
            };

            let core_path = search_dirs.iter().find_map(|base| {
                let direct = base.join(&core_name);
                if direct.is_file() {
                    return Some(direct);
                }
                Path::new(&core_name)
                    .file_name()
                    .map(|fname| base.join(fname))
                    .filter(|cand| cand.is_file())
            });

            let Some(core_path) = core_path else {
                if is_schema2 && capture_status == "complete" {
                    bail!(
                        "Missing PodDump core file '{}' for target {target_id}",
                        core_name
                    );
                }
                warnings.push(format!(
                    "Core file '{}' not found for target {target_id}; skipped",
                    core_name
                ));
                continue;
            };

            let core_sha256 = details
                .and_then(|d| d.get("core_sha256"))
                .or_else(|| p.get("core_sha256"))
                .or_else(|| p.get("sha256"))
                .and_then(|x| x.as_str())
                .map(String::from);

            if verify_hashes {
                if let Some(expected_sha) = core_sha256.as_deref() {
                    let actual = crate::capture::sha256_file(&core_path)?;
                    if !actual.eq_ignore_ascii_case(expected_sha) {
                        bail!(
                            "Pod core SHA256 mismatch for {}: expected {expected_sha}, got {actual}",
                            core_path.display()
                        );
                    }
                }
            }

            let cgroup = ident
                .and_then(|i| i.get("cgroup"))
                .or_else(|| p.get("cgroup"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let container_id = ident
                .and_then(|i| i.get("container_id"))
                .or_else(|| p.get("container_id"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let pod_uid = p
                .get("pod_uid")
                .and_then(|x| x.as_str())
                .map(String::from)
                .or_else(|| top_pod_uid.clone())
                .or_else(|| cgroup.as_deref().and_then(extract_pod_uid_from_cgroup));
            let executable = details
                .and_then(|d| d.get("executable"))
                .or_else(|| p.get("executable"))
                .or_else(|| p.get("exe"))
                .and_then(|x| x.as_str())
                .map(String::from);
            let args = details
                .and_then(|d| d.get("args"))
                .or_else(|| p.get("args"))
                .and_then(|x| x.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let begin_ns = p.get("begin_ns").and_then(|x| x.as_i64()).or(top_begin_ns);
            let end_ns = p.get("end_ns").and_then(|x| x.as_i64()).or(top_end_ns);
            let manifest_mappings = details
                .and_then(|d| d.get("mappings").or_else(|| d.get("ranges")))
                .or_else(|| p.get("mappings").or_else(|| p.get("ranges")))
                .and_then(|x| x.as_array())
                .map(|arr| parse_manifest_mappings(arr))
                .unwrap_or_default();

            targets.push(PodTarget {
                target_id,
                host_pid: pid,
                starttime_ticks: starttime,
                pod_uid,
                pod_name: p
                    .get("pod_name")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| top_pod_name.clone()),
                pod_namespace: p
                    .get("pod_namespace")
                    .and_then(|x| x.as_str())
                    .map(String::from)
                    .or_else(|| top_pod_namespace.clone()),
                container_id,
                container_name: p
                    .get("container_name")
                    .and_then(|x| x.as_str())
                    .map(String::from),
                cgroup,
                executable,
                args,
                capture_status,
                core_sha256,
                begin_ns,
                end_ns,
                core_path,
                manifest_path: abs.clone(),
                manifest_mappings,
            });
        }
        Ok(())
    };

    // Always prefer top-level `processes` first because PodDump Schema 2 includes both
    // `censuses` (without file/details) and `processes` (with captured core entries).
    if let Some(procs) = v.get("processes").and_then(|p| p.as_array()) {
        collect_list(procs)?;
    } else if let Some(censuses) = v.get("censuses").and_then(|c| c.as_array()) {
        for census in censuses.iter().rev() {
            if let Some(procs) = census.get("processes").and_then(|p| p.as_array()) {
                collect_list(procs)?;
            }
        }
    }

    targets.sort_by_key(|t| (t.host_pid, t.starttime_ticks));

    Ok(PodManifestLoaded {
        manifest_path: abs,
        manifest_sha256,
        schema,
        node: top_node,
        boot_id: top_boot_id,
        pod_uid: top_pod_uid,
        pod_name: top_pod_name,
        pod_namespace: top_pod_namespace,
        begin_ns: top_begin_ns,
        end_ns: top_end_ns,
        status: top_status,
        targets,
        warnings,
    })
}

fn parse_manifest_mappings(arr: &[serde_json::Value]) -> Vec<MappingInfo> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.get("selected").and_then(|x| x.as_bool()) == Some(false) {
            continue;
        }
        let Some(start) = item.get("start").and_then(|x| x.as_u64()) else {
            continue;
        };
        let Some(end) = item.get("end").and_then(|x| x.as_u64()) else {
            continue;
        };
        if end <= start {
            continue;
        }
        let flags = if let Some(n) = item.get("flags").and_then(|x| x.as_u64()) {
            n as u32
        } else if let Some(s) = item.get("flags").and_then(|x| x.as_str()) {
            let mut f = 0u32;
            if s.contains('r') {
                f |= 4;
            }
            if s.contains('w') {
                f |= 2;
            }
            if s.contains('x') {
                f |= 1;
            }
            f
        } else {
            0
        };
        let file_offset = item
            .get("file_offset")
            .or_else(|| item.get("offset"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let path = item
            .get("path")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        out.push(MappingInfo {
            start,
            end,
            file_offset,
            flags,
            path,
        });
    }
    out
}

/// Validate and normalize a strict Kubernetes Pod UID (36-char hyphenated/underscored UUID or 32-char hex).
pub fn parse_strict_pod_uuid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    if b.len() == 36 {
        for (i, &ch) in b.iter().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if ch != b'-' && ch != b'_' {
                    return None;
                }
            } else if !ch.is_ascii_hexdigit() {
                return None;
            }
        }
        return Some(trimmed.replace('_', "-").to_ascii_lowercase());
    }
    if b.len() == 32 && b.iter().all(|ch| ch.is_ascii_hexdigit()) {
        let lower = trimmed.to_ascii_lowercase();
        return Some(format!(
            "{}-{}-{}-{}-{}",
            &lower[0..8],
            &lower[8..12],
            &lower[12..16],
            &lower[16..20],
            &lower[20..32]
        ));
    }
    None
}

pub fn extract_pod_uid_from_cgroup(cg: &str) -> Option<String> {
    for part in cg.split('/') {
        let lower = part.to_ascii_lowercase();
        let core = lower.strip_suffix(".slice").unwrap_or(&lower);
        if let Some(rest) = core.strip_prefix("pod") {
            if let Some(uid) = parse_strict_pod_uuid(rest) {
                return Some(uid);
            }
        }
        for delim in ["-pod", "_pod", ":pod"] {
            if let Some(idx) = core.rfind(delim) {
                if let Some(uid) = parse_strict_pod_uuid(&core[idx + delim.len()..]) {
                    return Some(uid);
                }
            }
        }
    }
    None
}

#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        b.get(off..off + 2).context("EOF")?.try_into().unwrap(),
    ))
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(off..off + 4).context("EOF")?.try_into().unwrap(),
    ))
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(off..off + 8).context("EOF")?.try_into().unwrap(),
    ))
}
