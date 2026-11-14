use crate::capture::{DumpCase, RangeStatus};
use crate::isf::Isf;
use crate::paging::PageTable;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::sync::Arc;

pub struct LinuxKernel {
    pub case: Arc<DumpCase>,
    pub isf: Arc<Isf>,
    pub layer: PageTable,
    pub relocation: u64,
    pub root_pgt_physical: u64,
    pub banner_physical: u64,
    pub direct_base: u64,
    pub vmemmap_base: u64,
}

impl LinuxKernel {
    pub fn initialize(case: Arc<DumpCase>, isf: Arc<Isf>) -> Result<Self> {
        let banner = case
            .kernel_banner()
            .context("Missing kernel_banner in manifest.source")?
            .to_string();
        let captured = case.source_symbols();
        let cap_banner = *captured
            .get("linux_banner")
            .context("Missing linux_banner in manifest.source.symbols")?;
        let cap_init_task = *captured
            .get("init_task")
            .context("Missing init_task in manifest.source.symbols")?;

        let isf_banner = isf
            .symbol_addr("linux_banner")
            .context("Missing linux_banner in ISF")?;
        let isf_init_task = isf
            .symbol_addr("init_task")
            .context("Missing init_task in ISF")?;

        let rel_banner = cap_banner.wrapping_sub(isf_banner);
        let rel_init = cap_init_task.wrapping_sub(isf_init_task);
        if rel_banner != rel_init {
            bail!("Captured symbols disagree with ISF relocation");
        }
        let relocation = rel_banner;
        if relocation % 4096 != 0 {
            bail!("Unaligned kernel relocation: {relocation:#x}");
        }

        let root_name = ["init_top_pgt", "init_level4_pgt", "swapper_pg_dir"]
            .into_iter()
            .find(|n| isf.symbol_addr(n).is_some())
            .context("ISF has no supported kernel page-table symbol")?;
        let root_symbol = isf.symbol_addr(root_name).unwrap();
        let direct_base = case
            .page_offset_base()
            .context("Missing page_offset_base in manifest.source")?;

        let mut needle = banner.as_bytes().to_vec();
        needle.push(0);
        let nlen = needle.len();
        let alignment = 0x200000u64;
        let residue = (isf_banner.wrapping_sub(0xFFFFFFFF80000000)) % alignment;

        let mut seen = HashSet::new();
        let mut accepted: Option<(u64, u64)> = None;

        for r in &case.ranges {
            if r.status != RangeStatus::Selected {
                continue;
            }
            let mut pos = r.start + (residue.wrapping_sub(r.start) % alignment);
            while pos + (nlen as u64) <= r.end {
                if let Some(slice) = case.slice_physical(pos, nlen) {
                    if slice == needle.as_slice() {
                        let root = pos.wrapping_add(root_symbol).wrapping_sub(isf_banner);
                        if root > 0 && root % 4096 == 0 && seen.insert(root) {
                            let pt = PageTable::new(Arc::clone(&case), root);
                            if Self::verify_root(
                                &pt,
                                &isf,
                                relocation,
                                isf_banner,
                                pos,
                                root_symbol,
                                root,
                                direct_base,
                                &needle,
                            ) {
                                if accepted.is_some() {
                                    bail!("Multiple valid kernel page tables found");
                                }
                                accepted = Some((root, pos));
                            }
                        }
                    }
                }
                pos += alignment;
            }
        }

        let (root_pgt_physical, banner_physical) =
            accepted.context("Cannot uniquely validate a four-level kernel page table")?;
        let layer = PageTable::new(Arc::clone(&case), root_pgt_physical);

        let vmemmap_base = isf
            .symbol_addr("vmemmap_base")
            .and_then(|a| layer.read_u64(a.wrapping_add(relocation)).ok())
            .unwrap_or(0xffffea0000000000);

        Ok(Self {
            case,
            isf,
            layer,
            relocation,
            root_pgt_physical,
            banner_physical,
            direct_base,
            vmemmap_base,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_root(
        pt: &PageTable,
        isf: &Isf,
        relocation: u64,
        isf_banner: u64,
        banner_phys: u64,
        root_symbol: u64,
        root: u64,
        direct_base: u64,
        needle: &[u8],
    ) -> bool {
        let banner_va = isf_banner.wrapping_add(relocation);
        if pt.translate(banner_va).ok() != Some(banner_phys) {
            return false;
        }
        if pt.read(banner_va, needle.len()).ok().as_deref() != Some(needle) {
            return false;
        }
        if pt.translate(root_symbol.wrapping_add(relocation)).ok() != Some(root) {
            return false;
        }
        if pt.translate(direct_base.wrapping_add(root)).ok() != Some(root) {
            return false;
        }
        if let Some(init_addr) = isf.symbol_addr("init_task") {
            let init_va = init_addr.wrapping_add(relocation);
            if let (Some(pid_off), Some(comm_off)) = (
                isf.field_offset("task_struct", "pid"),
                isf.field_offset("task_struct", "comm"),
            ) {
                if pt.read_i32(init_va + pid_off).ok() != Some(0) {
                    return false;
                }
                let comm = pt.read_cstring(init_va + comm_off, 16).unwrap_or_default();
                if comm != "swapper" && comm != "swapper/0" {
                    return false;
                }
            }
        }
        true
    }

    #[inline]
    pub fn symbol_va(&self, name: &str) -> Option<u64> {
        self.isf
            .symbol_addr(name)
            .map(|a| a.wrapping_add(self.relocation))
    }

    pub fn text_bounds(&self) -> Option<(u64, u64)> {
        let stext = self.symbol_va("_stext")?;
        let etext = self.symbol_va("_etext")?;
        if etext > stext {
            Some((stext, etext))
        } else {
            None
        }
    }

    pub fn resolve_symbol(&self, va: u64) -> Option<String> {
        let static_va = va.wrapping_sub(self.relocation);
        let (name, delta) = self.isf.resolve_address(static_va, 0x2000)?;
        if delta == 0 {
            Some(name)
        } else {
            Some(format!("{name}+{delta:#x}"))
        }
    }

    pub fn task_regs_offset(&self) -> u64 {
        if let (Some(top), Some(base)) = (
            self.isf.symbol_addr("__top_init_kernel_stack"),
            self.isf.symbol_addr("init_stack"),
        ) {
            let diff = top.wrapping_sub(base);
            if (4096..=65536).contains(&diff) {
                return diff;
            }
        }
        let pt_regs_size = self.isf.type_size("pt_regs").unwrap_or(168);
        16384u64.saturating_sub(pt_regs_size)
    }

    #[inline]
    pub fn init_task_va(&self) -> Result<u64> {
        self.symbol_va("init_task").context("Missing init_task")
    }

    #[inline]
    pub fn field_off(&self, ty: &str, field: &str) -> Result<u64> {
        self.isf
            .field_offset(ty, field)
            .with_context(|| format!("Missing ISF field {ty}.{field}"))
    }

    #[inline]
    pub fn read_ptr(&self, struct_va: u64, ty: &str, field: &str) -> Result<u64> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u64(struct_va + off)
    }

    #[inline]
    pub fn read_u64_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u64> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u64(struct_va + off)
    }

    #[inline]
    pub fn read_u32_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u32> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u32(struct_va + off)
    }

    #[inline]
    pub fn read_i32_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<i32> {
        let off = self.field_off(ty, field)?;
        self.layer.read_i32(struct_va + off)
    }

    #[inline]
    pub fn read_u16_field(&self, struct_va: u64, ty: &str, field: &str) -> Result<u16> {
        let off = self.field_off(ty, field)?;
        self.layer.read_u16(struct_va + off)
    }
}
