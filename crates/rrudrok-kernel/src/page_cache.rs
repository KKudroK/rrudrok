use crate::processes::is_kvaddr;
use anyhow::{bail, Result};
use rrudrok_core::capture::DumpCase;
use rrudrok_core::linux::LinuxKernel;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileExtent {
    pub file_offset: u64,
    pub phys_addr: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PageCacheWalk {
    pub cached_pages: i64,
    pub cached_bytes: i64,
    pub extents: Vec<FileExtent>,
    pub issues: Vec<String>,
}

pub struct XArrayHelper {
    vmemmap_base: u64,
    page_size: u64,
    xa_head_off: u64,
    xa_node_shift_off: u64,
    xa_node_offset_off: u64,
    xa_node_count_off: u64,
    xa_node_slots_off: u64,
    folio_flags_1_off: Option<u64>,
    address_mask: u64,
}

impl XArrayHelper {
    pub fn new(kernel: &LinuxKernel) -> Self {
        let page_size = kernel.isf.type_size("page").unwrap_or(64).max(64);
        let xa_head_off = kernel
            .isf
            .nested_offset("address_space", "i_pages.xa_head")
            .unwrap_or(8);
        let xa_node_shift_off = kernel.isf.field_offset("xa_node", "shift").unwrap_or(0);
        let xa_node_offset_off = kernel.isf.field_offset("xa_node", "offset").unwrap_or(1);
        let xa_node_count_off = kernel.isf.field_offset("xa_node", "count").unwrap_or(2);
        let xa_node_slots_off = kernel.isf.field_offset("xa_node", "slots").unwrap_or(32);
        let folio_flags_1_off = kernel.isf.field_offset("folio", "_flags_1");

        Self {
            vmemmap_base: kernel.vmemmap_base,
            page_size,
            xa_head_off,
            xa_node_shift_off,
            xa_node_offset_off,
            xa_node_count_off,
            xa_node_slots_off,
            folio_flags_1_off,
            address_mask: (1u64 << 57) - 1,
        }
    }

    pub fn walk_mapping(
        &self,
        kernel: &LinuxKernel,
        mapping_va: u64,
        file_size: i64,
    ) -> PageCacheWalk {
        let mut out = PageCacheWalk::default();
        let xa_head = match kernel.layer.read_u64(mapping_va + self.xa_head_off) {
            Ok(v) => v,
            Err(_) => return out,
        };
        if xa_head == 0 {
            return out;
        }

        let mut stack: Vec<(u64, u64, usize)> = vec![(xa_head, 0, 0)];
        let mut seen_nodes: HashSet<u64> = HashSet::new();
        let mut seen_folios: HashSet<u64> = HashSet::new();
        let mut raw_pages: Vec<(u64, u64, u64)> = Vec::new(); // (file_offset, phys, len)

        while let Some((value, base_index, depth)) = stack.pop() {
            if depth > 12 || seen_nodes.len() > 8192 || seen_folios.len() > 65536 {
                out.issues.push("xarray_traversal_bound".to_string());
                break;
            }
            if value == 0 || (value & 1) != 0 {
                // empty or swap/exceptional value
                continue;
            }
            if (value & 3) == 2 {
                if value <= 4096 {
                    // sibling or internal entry
                    continue;
                }
                let node_va = value - 2;
                if !is_kvaddr(node_va) || !seen_nodes.insert(node_va) {
                    continue;
                }
                let shift = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_shift_off)
                    .unwrap_or(255);
                let _offset = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_offset_off)
                    .unwrap_or(0);
                let _count = kernel
                    .layer
                    .read_u8(node_va + self.xa_node_count_off)
                    .unwrap_or(0);
                if shift > 60 || shift % 6 != 0 {
                    continue;
                }
                let Ok(slots_raw) = kernel.layer.read(node_va + self.xa_node_slots_off, 64 * 8)
                else {
                    continue;
                };
                for (slot_idx, chunk) in slots_raw.chunks_exact(8).enumerate().rev() {
                    let item = u64::from_le_bytes(chunk.try_into().unwrap());
                    if item == 0 || (item & 1) != 0 {
                        continue;
                    }
                    if (item & 3) == 2 && item <= 4096 {
                        // sibling entry points at earlier slot in same node
                        continue;
                    }
                    let child_index = base_index + ((slot_idx as u64) << shift);
                    stack.push((item, child_index, depth + 1));
                }
                continue;
            }

            // Regular folio/page pointer
            if !is_kvaddr(value) || !seen_folios.insert(value) {
                continue;
            }
            let Some(phys) = self.page_physical(value) else {
                continue;
            };
            // Determine folio order if compound/large folio (bits 0..=7 of _flags_1 on modern kernels, bounded cleanly)
            let order = self.folio_order(kernel, value);
            let nr_pages = 1u64 << order;
            let file_off = base_index * PAGE_SIZE;
            for p_idx in 0..nr_pages {
                let page_phys = phys + p_idx * PAGE_SIZE;
                if kernel
                    .case
                    .slice_physical(page_phys, PAGE_SIZE as usize)
                    .is_some()
                {
                    raw_pages.push((file_off + p_idx * PAGE_SIZE, page_phys, PAGE_SIZE));
                    out.cached_pages += 1;
                }
            }
        }

        if raw_pages.is_empty() {
            return out;
        }
        raw_pages.sort_by_key(|p| p.0);

        // Coalesce contiguous file offsets & physical extents, capped reasonably at file_size when nonzero
        let size_cap = if file_size > 0 {
            Some(file_size as u64)
        } else {
            None
        };
        for (foff, phys, len) in raw_pages {
            if let Some(cap) = size_cap {
                if foff >= cap {
                    continue;
                }
            }
            if let Some(last) = out.extents.last_mut() {
                if last.file_offset + last.length == foff && last.phys_addr + last.length == phys {
                    last.length += len;
                    continue;
                }
            }
            out.extents.push(FileExtent {
                file_offset: foff,
                phys_addr: phys,
                length: len,
            });
        }
        out.cached_bytes = out.cached_pages * (PAGE_SIZE as i64);
        out
    }

    fn page_physical(&self, folio_va: u64) -> Option<u64> {
        let masked_ptr = folio_va & self.address_mask;
        let masked_base = self.vmemmap_base & self.address_mask;
        let delta = masked_ptr.checked_sub(masked_base)?;
        if delta % self.page_size != 0 {
            return None;
        }
        Some((delta / self.page_size) * PAGE_SIZE)
    }

    fn folio_order(&self, kernel: &LinuxKernel, folio_va: u64) -> u32 {
        let Some(off) = self.folio_flags_1_off else {
            return 0;
        };
        let Ok(head_flags) = kernel.layer.read_u64(folio_va) else {
            return 0;
        };
        // PG_head is typically bit 16 on 64-bit Linux, or compound page tail check: only inspect _flags_1
        // if large-folio bits could be valid. Bound order strictly to <= 9 (2 MiB folio) and verify next page.
        if (head_flags & (1 << 16)) != 0 || (head_flags & (1 << 17)) != 0 {
            if let Ok(flags1) = kernel.layer.read_u64(folio_va + off) {
                let ord = (flags1 & 0xff) as u32;
                if ord > 0 && ord <= 9 {
                    // Confirm second struct page compound_head points back to folio_va + 1
                    if let Ok(tail_head) = kernel.layer.read_u64(folio_va + self.page_size + 8) {
                        if tail_head == folio_va + 1 {
                            return ord;
                        }
                    }
                }
            }
        }
        0
    }
}

pub fn recover_file_bytes(
    case: &DumpCase,
    size_bytes: u64,
    extents: &[FileExtent],
) -> Result<Vec<u8>> {
    if extents.is_empty() {
        bail!("No page-cache physical extents recorded for this file");
    }
    let max_end = extents
        .iter()
        .map(|e| e.file_offset.saturating_add(e.length))
        .max()
        .unwrap_or(0);
    let target_len = if size_bytes > 0 {
        size_bytes
            .min(max_end.max(size_bytes))
            .min(128 * 1024 * 1024)
    } else {
        max_end.min(128 * 1024 * 1024)
    };
    let mut buf = vec![0u8; target_len as usize];
    let mut recovered_any = false;
    for ext in extents {
        if ext.file_offset >= target_len {
            continue;
        }
        let take = ext.length.min(target_len - ext.file_offset) as usize;
        if let Ok(bytes) = case.read_physical(ext.phys_addr, take) {
            let dst = ext.file_offset as usize;
            let n = bytes.len().min(buf.len().saturating_sub(dst));
            buf[dst..dst + n].copy_from_slice(&bytes[..n]);
            recovered_any = true;
        }
    }
    if !recovered_any {
        bail!("Cached physical pages were unavailable or policy-excluded in LiME capture");
    }
    Ok(buf)
}
