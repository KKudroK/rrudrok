//! Local image build events from the host journal's indexed entries.
//! Layout: https://systemd.io/JOURNAL_FILE_FORMAT/
use rrudrok_kernel::KernelAnalysisReport;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Serialize)]
pub(crate) struct BuildEvent {
    pub config_digest: String,
    pub journal_path: String,
    pub file_id: String,
    pub entry_offset: u64,
    pub realtime_usec: u64,
    pub boot_id: String,
}

fn number(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..)?.get(..8)?.try_into().ok()?,
    ))
}

// Only ranges actually read from the capture may contribute journal fields.
struct Journal {
    size: usize,
    // Each run contains adjacent logical bytes, even across physical page boundaries.
    runs: Vec<(usize, Vec<u8>)>,
}

impl Journal {
    fn read(
        report: &KernelAnalysisReport,
        file: &rrudrok_kernel::dcache::DcacheFileRecord,
    ) -> Option<Self> {
        let size = usize::try_from(file.size_bytes).ok()?;
        let mut runs: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut extents: Vec<_> = file.extents.iter().collect();
        extents.sort_by_key(|e| e.file_offset);
        for e in extents {
            let start = usize::try_from(e.file_offset).ok()?;
            let length = usize::try_from(e.length)
                .ok()?
                .min(size.saturating_sub(start));
            if length == 0 {
                continue;
            }
            let Ok(bytes) = report.kernel.case.read_physical(e.phys_addr, length) else {
                continue;
            };
            if let Some((offset, run)) = runs.last_mut() {
                let end = offset.checked_add(run.len())?;
                if end > start {
                    return None;
                }
                if end == start {
                    run.extend_from_slice(&bytes);
                    continue;
                }
            }
            runs.push((start, bytes));
        }
        Some(Self { size, runs })
    }

    fn get(&self, start: usize, size: usize) -> Option<&[u8]> {
        let i = self
            .runs
            .partition_point(|(offset, _)| *offset <= start)
            .checked_sub(1)?;
        let (offset, run) = &self.runs[i];
        run.get(start - offset..)?.get(..size)
    }
}

fn object(data: &Journal, offset: u64, kind: u8) -> Option<&[u8]> {
    let offset = usize::try_from(offset).ok()?;
    let tail = data.get(offset, 16)?;
    if offset % 8 != 0 || tail.first() != Some(&kind) || tail.get(1) != Some(&0) {
        return None;
    }
    let size = usize::try_from(number(tail, 8)?).ok()?;
    (size >= 16).then(|| data.get(offset, size)).flatten()
}

fn pointer(bytes: &[u8], compact: bool) -> Option<u64> {
    if compact {
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as u64)
    } else {
        number(bytes, 0)
    }
}

fn build_config(data: &Journal, entry: &[u8], compact: bool, boot: &[u8]) -> Option<String> {
    if entry.get(40..56)? != boot {
        return None;
    }
    let mut fields = BTreeMap::new();
    let width = if compact { 4 } else { 16 };
    let items = entry.get(64..)?;
    if items.len() % width != 0 || items.len() / width > 1024 {
        return None;
    }
    for item in items.chunks_exact(width) {
        let field =
            object(data, pointer(item, compact)?, 1)?.get(if compact { 72 } else { 64 }..)?;
        let eq = field.iter().position(|b| *b == b'=')?;
        let key = &field[..eq];
        if matches!(
            key,
            b"_EXE"
                | b"_TRANSPORT"
                | b"PODMAN_TYPE"
                | b"PODMAN_EVENT"
                | b"PODMAN_ID"
                | b"PODMAN_NAME"
        ) && fields
            .insert(key, std::str::from_utf8(&field[eq + 1..]).ok()?)
            .is_some()
        {
            return None;
        }
    }
    let field = |key: &[u8]| fields.get(key).copied();
    if field(b"_TRANSPORT") != Some("journal")
        || field(b"PODMAN_TYPE") != Some("image")
        || field(b"PODMAN_EVENT") != Some("build")
        || !matches!(field(b"_EXE"), Some("/usr/bin/podman" | "/bin/podman"))
    {
        return None;
    }
    // Libpod versions place the completed build's image ID in ID or Name.
    let id = field(b"PODMAN_ID")
        .filter(|s| !s.is_empty())
        .or_else(|| field(b"PODMAN_NAME"))?;
    let tagged = format!("sha256:{}", id.strip_prefix("sha256:").unwrap_or(id));
    super::image_identity::manifest_digest(&tagged)?;
    Some(tagged)
}

fn visit_builds(data: &Journal, boot: &[u8], mut emit: impl FnMut(String, u64, u64)) {
    let Some(head) = data.get(0, 208) else {
        return;
    };
    if head.get(..8) != Some(b"LPKSHHRH") || boot.len() != 16 {
        return;
    }
    let Some(flags) = head
        .get(12..16)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
    else {
        return;
    };
    if flags & !31 != 0 {
        return;
    }
    let compact = flags & 16 != 0;
    let Some(header) = number(head, 88).filter(|s| *s >= 208 && *s <= data.size as u64) else {
        return;
    };
    let Some(mut offset) = number(head, 176) else {
        return;
    };
    let mut previous = 0;
    // The global entry array references committed entries in increasing file order.
    while offset >= header {
        let Some(array) = object(data, offset, 6) else {
            break;
        };
        let Some(items) = array.get(24..) else {
            break;
        };
        for item in items.chunks_exact(if compact { 4 } else { 8 }) {
            let Some(pos) = pointer(item, compact) else {
                return;
            };
            if pos == 0 {
                break;
            }
            if pos <= previous || pos < header {
                return;
            }
            previous = pos;
            if let Some(entry) = object(data, pos, 3) {
                if let Some(id) = build_config(data, entry, compact, boot) {
                    if let Some(time) = number(entry, 24) {
                        emit(id, pos, time);
                    }
                }
            }
        }
        let Some(next) = number(array, 16).filter(|next| *next > offset) else {
            break;
        };
        offset = next;
    }
}

pub(crate) fn local_builds(report: &KernelAnalysisReport) -> Vec<BuildEvent> {
    let host_ns = report
        .processes
        .iter()
        .find(|p| p.host_pid == 1)
        .and_then(|p| p.mntns_inum);
    let writers: HashSet<_> = report
        .processes
        .iter()
        .filter(|p| {
            p.pod_uid.is_none()
                && p.container_id.is_none()
                && rrudrok_kernel::processes::is_journal_executable(p.exe_path.as_deref())
                && (p.mntns_inum.is_some_and(|ns| Some(ns) == host_ns)
                    || p.cgroup_path.as_deref() == Some("/system.slice/systemd-journald.service"))
        })
        .map(|p| p.process_key.as_str())
        .collect();
    let journals: HashSet<_> = report
        .fds
        .iter()
        .filter(|fd| {
            writers.contains(fd.process_key.as_str()) && fd.path.ends_with("/system.journal")
        })
        .filter_map(|fd| fd.inode_address.as_deref())
        .collect();
    let Ok(boot) = hex::decode(report.boot_id.replace('-', "")) else {
        return vec![];
    };
    let mut builds = Vec::new();
    let mut seen = HashSet::new();
    for file in &report.dcache_files {
        if !journals.contains(file.inode_address.as_str()) || file.extents.is_empty() {
            continue;
        }
        let Some(bytes) = Journal::read(report, file) else {
            continue;
        };
        visit_builds(&bytes, &boot, |id, pos, time| {
            if seen.insert((file.inode_address.as_str(), pos)) {
                builds.push(BuildEvent {
                    config_digest: id,
                    journal_path: file.path.clone(),
                    file_id: file.file_id.clone(),
                    entry_offset: pos,
                    realtime_usec: time,
                    boot_id: report.boot_id.clone(),
                });
            }
        });
    }
    builds
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_object(buf: &mut Vec<u8>, payload: &[u8], compact: bool) -> u64 {
        buf.resize(buf.len().next_multiple_of(8), 0);
        let offset = buf.len();
        let header = if compact { 72 } else { 64 };
        buf.resize(offset + header, 0);
        buf[offset] = 1;
        buf[offset + 8..offset + 16]
            .copy_from_slice(&((header + payload.len()) as u64).to_le_bytes());
        buf.extend_from_slice(payload);
        offset as u64
    }

    #[test]
    fn only_indexed_same_boot_builds_with_complete_trusted_fields() {
        for compact in [true, false] {
            let mut buf = vec![0; 240];
            buf[..8].copy_from_slice(b"LPKSHHRH");
            buf[12] = if compact { 16 } else { 0 };
            buf[88..96].copy_from_slice(&208u64.to_le_bytes());
            buf[176..184].copy_from_slice(&208u64.to_le_bytes());
            buf[208] = 6;
            buf[216..224].copy_from_slice(&32u64.to_le_bytes());
            let id = "ad".repeat(32);
            let name = format!("PODMAN_NAME={id}");
            let mut links = Vec::new();
            for field in [
                "_TRANSPORT=journal",
                "_EXE=/usr/bin/podman",
                "PODMAN_TYPE=image",
                "PODMAN_EVENT=build",
                &name,
            ] {
                links.push(data_object(&mut buf, field.as_bytes(), compact));
            }
            buf.resize(buf.len().next_multiple_of(8), 0);
            let entry = buf.len();
            buf[232..240].copy_from_slice(&(entry as u64).to_le_bytes());
            buf.resize(entry + 64, 0);
            buf[entry] = 3;
            buf[entry + 40..entry + 56].fill(17);
            for offset in &links {
                if compact {
                    buf.extend_from_slice(&(*offset as u32).to_le_bytes());
                } else {
                    buf.extend_from_slice(&offset.to_le_bytes());
                    buf.extend_from_slice(&[0; 8]);
                }
            }
            let size = (buf.len() - entry) as u64;
            buf[entry + 8..entry + 16].copy_from_slice(&size.to_le_bytes());
            let size = buf.len();
            let mut journal = Journal {
                size,
                runs: vec![(0, buf)],
            };
            let ids = |j: &Journal, boot| {
                let mut found = Vec::new();
                visit_builds(j, &[boot; 16], |id, _, _| found.push(id));
                found
            };
            assert_eq!(ids(&journal, 17), [format!("sha256:{id}")]);
            assert!(ids(&journal, 18).is_empty());
            let field_end =
                links[3] as usize + if compact { 72 } else { 64 } + "PODMAN_EVENT=build".len();
            journal.runs[0].1[field_end - 5..field_end].copy_from_slice(b"pull ");
            assert!(ids(&journal, 17).is_empty());
            journal.runs[0].1[field_end - 5..field_end].copy_from_slice(b"build");
            let original = journal.runs.pop().unwrap().1;
            journal.runs = vec![
                (0, original[..links[1] as usize].to_vec()),
                (links[2] as usize, original[links[2] as usize..].to_vec()),
            ];
            assert!(ids(&journal, 17).is_empty());
            journal.runs = vec![(0, original)];
            journal.runs[0].1[232..240].fill(0);
            assert!(ids(&journal, 17).is_empty());
        }
    }
}
