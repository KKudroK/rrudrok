//! Resolve an indexed JSON record using the public result store.
use anyhow::{ensure, Context, Result};
use rusqlite::Connection;
use serde_json::Value;
use std::path::Path;

pub(crate) struct Packs<'a> {
    db: &'a Connection,
    directory: &'a Path,
}
impl<'a> Packs<'a> {
    pub(crate) fn new(db: &'a Connection, directory: &'a Path) -> Self {
        Self { db, directory }
    }
    pub(crate) fn record(&mut self, path: &str, offset: u64, len: u64) -> Result<Value> {
        ensure!(len > 0, "Invalid record range in {path}");
        let data = crate::result_store::read_range(
            self.db,
            self.directory,
            path,
            offset,
            len.try_into()?,
        )?;
        serde_json::from_slice(&data)
            .with_context(|| format!("Invalid record in {path} at {offset}"))
    }
}
