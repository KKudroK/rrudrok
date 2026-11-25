use rrudrok_kernel::KernelAnalysisReport;

// Only ranges actually read from the capture may contribute journal fields.
pub(super) struct CapturedFile {
    pub(super) size: usize,
    // Each run contains adjacent logical bytes, even across physical page boundaries.
    pub(super) runs: Vec<(usize, Vec<u8>)>,
}

impl CapturedFile {
    pub(super) fn read(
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

    pub(super) fn lines(&self) -> impl Iterator<Item = (usize, &[u8])> {
        self.runs.iter().flat_map(|(start, bytes)| {
            let mut offset = *start;
            bytes
                .split_inclusive(|b| *b == b'\n')
                .filter_map(move |line| {
                    let pos = offset;
                    offset += line.len();
                    if (pos == *start && pos != 0) || line.len() > 1024 * 1024 {
                        return None;
                    }
                    Some((pos, line.strip_suffix(b"\n")?))
                })
        })
    }
    pub(super) fn get(&self, start: usize, size: usize) -> Option<&[u8]> {
        let i = self
            .runs
            .partition_point(|(offset, _)| *offset <= start)
            .checked_sub(1)?;
        let (offset, run) = &self.runs[i];
        run.get(start - offset..)?.get(..size)
    }
}
