//! Resolve relative pack paths once and read only the indexed byte range.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Component, Path},
};

pub(crate) struct Packs {
    root: std::path::PathBuf,
    files: BTreeMap<String, (File, u64)>,
}
impl Packs {
    pub(crate) fn new(dir: &Path) -> Result<Self> {
        Ok(Self {
            root: dir.canonicalize()?,
            files: BTreeMap::new(),
        })
    }
    pub(crate) fn record(&mut self, path: &str, offset: u64, len: u64) -> Result<Value> {
        use std::collections::btree_map::Entry;
        ensure!(
            Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
            "Invalid evidence pack path"
        );
        let (file, size) = match self.files.entry(path.to_owned()) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => {
                let full = self
                    .root
                    .join(path)
                    .canonicalize()
                    .with_context(|| format!("Missing evidence pack {path}"))?;
                ensure!(
                    full.starts_with(&self.root),
                    "Evidence pack outside analysis directory"
                );
                let file = File::open(full)?;
                let size = file.metadata()?.len();
                e.insert((file, size))
            }
        };
        ensure!(
            len > 0 && offset.checked_add(len).is_some_and(|end| end <= *size),
            "Invalid record range in {path}"
        );
        file.seek(SeekFrom::Start(offset))?;
        // Buffer the bounded record. Parsing from an unbuffered File would issue a syscall per byte.
        let mut bytes = Vec::new();
        file.take(len).read_to_end(&mut bytes)?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("Invalid record in {path} at {offset}"))
    }
}
